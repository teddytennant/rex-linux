// Windows-side helpers that let Rex for Windows, running under Wine, use a
// native Linux Rex server. One program, two jobs, picked by its file name:
//
//   ssh.exe         Rex runs `ssh ... -- HOST CMD...` to reach remote hosts.
//                   We hand the call to the Linux rex-ssh script.
//   rex-bridge.exe  Serves the named pipe Rex expects its local server on,
//                   and relays each connection to the Linux server's Unix
//                   socket (Wine's AF_UNIX reaches real Unix sockets), or
//                   through `rex __internal dial-stdio` if that fails.
//
// Wine starts Linux programs, but gives them /dev/null for stdin and stdout
// and gives the Windows caller no handle to wait on. So every Linux process
// here is started through rex-ssh with a private directory, where it makes
// FIFOs for its stdio and leaves its exit status.
//
// Build: zig cc -target x86_64-windows-gnu -Os -s -o rexwine.exe rexwine.c -ladvapi32 -lshell32 -lws2_32

#include <winsock2.h>
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static wchar_t script[MAX_PATH + 16];
static char sock_path[108]; // the Linux server's socket, from --socket

static void die(const char *what) {
	fprintf(stderr, "rexwine: %s failed (error %lu)\n", what, GetLastError());
	ExitProcess(255);
}

typedef struct {
	HANDLE in_w, out_r, err_r;
	wchar_t dir[160];
} unix_proc;

// Start `rex-ssh --rex-fifo DIR <args>` and open its stdio FIFOs.
static BOOL spawn_unix(const wchar_t *args, unix_proc *p) {
	static volatile LONG seq;
	char dir_unix[128];
	snprintf(dir_unix, sizeof dir_unix, "/tmp/rex-ssh.%lu.%llu.%ld", GetCurrentProcessId(),
		(unsigned long long)GetTickCount64(), InterlockedIncrement(&seq));
	_snwprintf(p->dir, 160, L"Z:%hs", dir_unix);
	for (wchar_t *c = p->dir; *c; c++)
		if (*c == L'/') *c = L'\\';

	size_t cap = wcslen(script) + wcslen(args) + 200;
	wchar_t *cmd = HeapAlloc(GetProcessHeap(), 0, cap * sizeof(wchar_t));
	if (!cmd) return FALSE;
	_snwprintf(cmd, cap, L"\"%ls\" --rex-fifo %hs %ls", script, dir_unix, args);
	STARTUPINFOW si = {sizeof si};
	PROCESS_INFORMATION pi = {0};
	BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
	HeapFree(GetProcessHeap(), 0, cmd);
	if (!ok) return FALSE;
	if (pi.hThread) CloseHandle(pi.hThread);
	if (pi.hProcess) CloseHandle(pi.hProcess);

	wchar_t path[200];
	_snwprintf(path, 200, L"%ls\\ready", p->dir);
	for (int i = 0; GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES; i++) {
		if (i > 1500) {
			SetLastError(ERROR_TIMEOUT);
			return FALSE;
		}
		Sleep(5);
	}
	// Same order as rex-ssh opens them, so neither side blocks forever.
	_snwprintf(path, 200, L"%ls\\in", p->dir);
	p->in_w = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
	_snwprintf(path, 200, L"%ls\\out", p->dir);
	p->out_r = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	_snwprintf(path, 200, L"%ls\\err", p->dir);
	p->err_r = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	return p->in_w != INVALID_HANDLE_VALUE && p->out_r != INVALID_HANDLE_VALUE &&
		p->err_r != INVALID_HANDLE_VALUE;
}

// rex-ssh writes its status just before it exits.
static int reap_unix(unix_proc *p) {
	int code = 255;
	wchar_t path[200];
	_snwprintf(path, 200, L"%ls\\status", p->dir);
	for (int i = 0; i < 200; i++) {
		HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
			OPEN_EXISTING, 0, NULL);
		if (f != INVALID_HANDLE_VALUE) {
			char b[16] = {0};
			DWORD n = 0;
			ReadFile(f, b, sizeof b - 1, &n, NULL);
			CloseHandle(f);
			if (n > 0 && b[n - 1] == '\n') {
				code = atoi(b);
				break;
			}
		}
		Sleep(10);
	}
	DeleteFileW(path);
	RemoveDirectoryW(p->dir);
	return code;
}

// Copy until EOF. Either side may be an overlapped pipe handle.
typedef struct {
	HANDLE in, out;
	BOOL in_ov, out_ov, close_out;
	HANDLE cancel; // cancelled when we stop, so the other direction wakes up
} relay;

static BOOL io(HANDLE h, BOOL ov, BOOL write, void *buf, DWORD len, DWORD *done) {
	if (!ov)
		return write ? WriteFile(h, buf, len, done, NULL) : ReadFile(h, buf, len, done, NULL);
	OVERLAPPED o = {0};
	o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	BOOL ok = write ? WriteFile(h, buf, len, NULL, &o) : ReadFile(h, buf, len, NULL, &o);
	if (!ok && GetLastError() == ERROR_IO_PENDING) ok = TRUE;
	if (ok) ok = GetOverlappedResult(h, &o, done, TRUE);
	CloseHandle(o.hEvent);
	return ok;
}

static DWORD WINAPI pump(LPVOID arg) {
	relay *r = arg;
	char buf[65536];
	DWORD n, w;
	while (io(r->in, r->in_ov, FALSE, buf, sizeof buf, &n) && n > 0) {
		char *q = buf;
		while (n > 0) {
			if (!io(r->out, r->out_ov, TRUE, q, n, &w) || w == 0) goto done;
			q += w;
			n -= w;
		}
	}
done:
	if (r->close_out) CloseHandle(r->out);
	if (r->cancel) CancelIoEx(r->cancel, NULL);
	return 0;
}

// The part of our command line after argv[0], with its quoting untouched.
static const wchar_t *args_tail(const wchar_t *cl) {
	BOOL q = FALSE;
	while (*cl && (q || (*cl != L' ' && *cl != L'\t'))) {
		if (*cl == L'"') q = !q;
		cl++;
	}
	while (*cl == L' ' || *cl == L'\t') cl++;
	return cl;
}

static int run_ssh(void) {
	unix_proc p;
	if (!spawn_unix(args_tail(GetCommandLineW()), &p)) die("starting rex-ssh");
	relay rin = {GetStdHandle(STD_INPUT_HANDLE), p.in_w, FALSE, FALSE, TRUE, NULL};
	relay rout = {p.out_r, GetStdHandle(STD_OUTPUT_HANDLE), FALSE, FALSE, FALSE, NULL};
	relay rerr = {p.err_r, GetStdHandle(STD_ERROR_HANDLE), FALSE, FALSE, FALSE, NULL};
	CloseHandle(CreateThread(NULL, 0, pump, &rin, 0, NULL));
	HANDLE t[2] = {
		CreateThread(NULL, 0, pump, &rout, 0, NULL),
		CreateThread(NULL, 0, pump, &rerr, 0, NULL),
	};
	WaitForMultipleObjects(2, t, TRUE, INFINITE);
	return reap_unix(&p);
}

// --- straight to the server's socket -------------------------------------

typedef struct {
	ADDRESS_FAMILY sun_family;
	char sun_path[108];
} sockaddr_unix;

typedef struct {
	HANDLE pipe;
	SOCKET s;
	volatile LONG up_done;
} sock_conn;

// Server to app. When the server hangs up, keep cancelling the pipe read on
// the other side until it notices, so Rex sees the connection drop.
static DWORD WINAPI sock_down(LPVOID arg) {
	sock_conn *c = arg;
	char buf[65536];
	int n;
	DWORD w;
	while ((n = recv(c->s, buf, sizeof buf, 0)) > 0) {
		char *q = buf;
		while (n > 0) {
			if (!io(c->pipe, TRUE, TRUE, q, (DWORD)n, &w) || w == 0) goto done;
			q += w;
			n -= (int)w;
		}
	}
done:
	while (!c->up_done) {
		CancelIoEx(c->pipe, NULL);
		Sleep(20);
	}
	return 0;
}

// App to server, on the calling thread. FALSE if the socket can't be reached.
static BOOL serve_sock(HANDLE pipe) {
	if (!sock_path[0]) return FALSE;
	SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s == INVALID_SOCKET) return FALSE;
	sockaddr_unix a = {AF_UNIX, {0}};
	memcpy(a.sun_path, sock_path, sizeof a.sun_path);
	if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
		closesocket(s);
		return FALSE;
	}
	sock_conn c = {pipe, s, 0};
	HANDLE down = CreateThread(NULL, 0, sock_down, &c, 0, NULL);
	if (!down) {
		closesocket(s);
		return FALSE;
	}
	char buf[65536];
	DWORD n;
	while (io(pipe, TRUE, FALSE, buf, sizeof buf, &n) && n > 0) {
		char *q = buf;
		while (n > 0) {
			int w = send(s, q, (int)n, 0);
			if (w <= 0) goto done;
			q += w;
			n -= (DWORD)w;
		}
	}
done:
	InterlockedExchange(&c.up_done, 1);
	shutdown(s, SD_BOTH);
	WaitForSingleObject(down, INFINITE);
	CloseHandle(down);
	closesocket(s);
	return TRUE;
}

// --- one connection from Rex ------------------------------------------------

static DWORD WINAPI serve_conn(LPVOID arg) {
	HANDLE pipe = arg;
	if (serve_sock(pipe)) {
		FlushFileBuffers(pipe);
		DisconnectNamedPipe(pipe);
		CloseHandle(pipe);
		return 0;
	}
	unix_proc p;
	if (!spawn_unix(L"-T -- localhost \"GODEBUG= exec rex __internal dial-stdio\"", &p)) {
		fprintf(stderr, "rexwine: could not reach the Linux rex server (error %lu)\n", GetLastError());
		DisconnectNamedPipe(pipe);
		CloseHandle(pipe);
		return 0;
	}
	relay up = {pipe, p.in_w, TRUE, FALSE, TRUE, NULL};
	relay down = {p.out_r, pipe, FALSE, TRUE, FALSE, pipe};
	relay err = {p.err_r, GetStdHandle(STD_ERROR_HANDLE), FALSE, FALSE, FALSE, NULL};
	HANDLE t[3] = {
		CreateThread(NULL, 0, pump, &up, 0, NULL),
		CreateThread(NULL, 0, pump, &down, 0, NULL),
		CreateThread(NULL, 0, pump, &err, 0, NULL),
	};
	WaitForMultipleObjects(3, t, TRUE, INFINITE);
	for (int i = 0; i < 3; i++) CloseHandle(t[i]);
	CloseHandle(p.out_r);
	CloseHandle(p.err_r);
	FlushFileBuffers(pipe);
	DisconnectNamedPipe(pipe);
	CloseHandle(pipe);
	reap_unix(&p);
	return 0;
}

// The value after an option, e.g. --ready PATH, or NULL. Not freed: read once.
static const wchar_t *option(const wchar_t *name) {
	int argc;
	LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	for (int i = 1; argv && i + 1 < argc; i++)
		if (wcscmp(argv[i], name) == 0) return argv[i + 1];
	return NULL;
}

// --ready PATH: a Linux path to create once the pipe is being served, so
// the launcher starts Rex only after it can connect.
static void mark_ready(void) {
	int argc;
	LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	for (int i = 1; argv && i + 1 < argc; i++) {
		if (wcscmp(argv[i], L"--ready") != 0) continue;
		wchar_t path[MAX_PATH + 4];
		_snwprintf(path, MAX_PATH + 4, L"Z:%ls", argv[i + 1]);
		for (wchar_t *c = path; *c; c++)
			if (*c == L'/') *c = L'\\';
		HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
		if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
	}
	if (argv) LocalFree(argv);
}

static int run_bridge(void) {
	// One bridge per Wine prefix. Wine does not enforce
	// FILE_FLAG_FIRST_PIPE_INSTANCE, so a second one would serve the pipe too.
	CreateMutexW(NULL, FALSE, L"Local\\rex-linux-bridge");
	if (GetLastError() == ERROR_ALREADY_EXISTS) {
		mark_ready();
		return 0;
	}

	// --socket PATH: the Linux server's Unix socket, which the launcher looks up.
	const wchar_t *sock = option(L"--socket");
	if (sock) WideCharToMultiByte(CP_UTF8, 0, sock, -1, sock_path, sizeof sock_path - 1, NULL, NULL);
	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) sock_path[0] = 0;

	// Rex names its pipe after the user's SID: \\.\pipe\rex-S-1-5-21-...
	HANDLE tok;
	BYTE buf[256];
	DWORD len;
	LPWSTR sid;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) ||
		!GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len) ||
		!ConvertSidToStringSidW(((TOKEN_USER *)buf)->User.Sid, &sid))
		die("reading the user SID");
	wchar_t name[256];
	_snwprintf(name, 256, L"\\\\.\\pipe\\rex-%ls", sid);

	// Rex refuses a pipe that another account owns. Under Wine objects default
	// to being owned by Administrators, so own it, and let only us in.
	wchar_t sddl[400];
	_snwprintf(sddl, 400, L"O:%lsD:P(A;;GA;;;%ls)", sid, sid);
	SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, FALSE};
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
			&sa.lpSecurityDescriptor, NULL))
		die("building the pipe's security descriptor");

	BOOL first = TRUE;
	for (;;) {
		HANDLE pipe = CreateNamedPipeW(name,
			PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
			PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
			PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa);
		if (pipe == INVALID_HANDLE_VALUE) {
			if (first && GetLastError() == ERROR_ACCESS_DENIED) { // already served
				mark_ready();
				return 0;
			}
			if (!first) { // out of instances or memory for now; don't spin
				Sleep(100);
				continue;
			}
			die("CreateNamedPipe");
		}
		if (first) {
			first = FALSE;
			fprintf(stderr, "rexwine: serving %ls (%s)\n", name,
				sock_path[0] ? sock_path : "through rex __internal dial-stdio");
			fflush(stderr);
			mark_ready();
		}
		OVERLAPPED o = {0};
		o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
		BOOL ok = ConnectNamedPipe(pipe, &o);
		DWORD err = GetLastError();
		if (!ok && err == ERROR_IO_PENDING) {
			DWORD n;
			ok = GetOverlappedResult(pipe, &o, &n, TRUE);
		} else if (!ok && err == ERROR_PIPE_CONNECTED) {
			ok = TRUE;
		}
		CloseHandle(o.hEvent);
		if (!ok) {
			CloseHandle(pipe);
			continue;
		}
		HANDLE t = CreateThread(NULL, 0, serve_conn, pipe, 0, NULL);
		if (t) CloseHandle(t);
	}
}

int main(void) {
	wchar_t self[MAX_PATH];
	DWORD len = GetModuleFileNameW(NULL, self, MAX_PATH);
	if (len == 0 || len >= MAX_PATH) die("GetModuleFileName");
	wchar_t *base = wcsrchr(self, L'\\');
	base = base ? base + 1 : self;
	BOOL ssh = _wcsicmp(base, L"ssh.exe") == 0;
	*base = 0;
	_snwprintf(script, MAX_PATH + 16, L"%lsrex-ssh", self);
	ExitProcess(ssh ? run_ssh() : run_bridge());
}

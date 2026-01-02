#ifndef THREADPOOL_H
#define THREADPOOL_H

#include <windows.h>

// Simple thread pool for file processing
class ThreadPool {
private:
    struct WorkItem {
        wchar_t filepath[MAX_PATH];
        WorkItem* next;
    };

    HANDLE* threads;
    DWORD threadCount;
    CRITICAL_SECTION queueLock;
    HANDLE workAvailable;
    HANDLE shutdownEvent;
    WorkItem* queueHead;
    WorkItem* queueTail;
    bool shuttingDown;
    void* context; // For passing HCRYPTPROV or other context

    static DWORD WINAPI WorkerThread(LPVOID param) {
        ThreadPool* pool = (ThreadPool*)param;
        return pool->WorkerThreadProc();
    }

    DWORD WorkerThreadProc() {
        while (true) {
            HANDLE events[2] = { workAvailable, shutdownEvent };
            DWORD result = WaitForMultipleObjects(2, events, FALSE, INFINITE);

            if (result == WAIT_OBJECT_0 + 1) {
                // Shutdown event
                break;
            }

            WorkItem* item = NULL;

            EnterCriticalSection(&queueLock);
            if (queueHead != NULL) {
                item = queueHead;
                queueHead = item->next;
                if (queueHead == NULL) {
                    queueTail = NULL;
                }
            }
            LeaveCriticalSection(&queueLock);

            if (item != NULL) {
                // Process the file
                ProcessFile(item->filepath);
                delete item;
            }
        }
        return 0;
    }

protected:
    // Override this in derived classes
    virtual void ProcessFile(const wchar_t* filepath) = 0;

public:
    ThreadPool(DWORD numThreads, void* ctx = NULL) : context(ctx), shuttingDown(false) {
        threadCount = numThreads;
        if (threadCount == 0) {
            SYSTEM_INFO sysInfo;
            GetSystemInfo(&sysInfo);
            threadCount = sysInfo.dwNumberOfProcessors * 2;
        }

        InitializeCriticalSection(&queueLock);
        workAvailable = CreateEvent(NULL, FALSE, FALSE, NULL);
        shutdownEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        queueHead = NULL;
        queueTail = NULL;

        threads = new HANDLE[threadCount];
        for (DWORD i = 0; i < threadCount; i++) {
            threads[i] = CreateThread(NULL, 0, WorkerThread, this, 0, NULL);
        }
    }

    virtual ~ThreadPool() {
        Shutdown();
        DeleteCriticalSection(&queueLock);
        CloseHandle(workAvailable);
        CloseHandle(shutdownEvent);
        delete[] threads;
    }

    void AddWork(const wchar_t* filepath) {
        if (shuttingDown) return;

        WorkItem* item = new WorkItem;
        wcscpy_s(item->filepath, MAX_PATH, filepath);
        item->next = NULL;

        EnterCriticalSection(&queueLock);
        if (queueTail == NULL) {
            queueHead = queueTail = item;
        }
        else {
            queueTail->next = item;
            queueTail = item;
        }
        LeaveCriticalSection(&queueLock);

        SetEvent(workAvailable);
    }

    void Shutdown() {
        if (shuttingDown) return;
        shuttingDown = true;

        SetEvent(shutdownEvent);
        WaitForMultipleObjects(threadCount, threads, TRUE, INFINITE);

        for (DWORD i = 0; i < threadCount; i++) {
            CloseHandle(threads[i]);
        }

        // Clean up remaining work items
        EnterCriticalSection(&queueLock);
        while (queueHead != NULL) {
            WorkItem* item = queueHead;
            queueHead = item->next;
            delete item;
        }
        queueTail = NULL;
        LeaveCriticalSection(&queueLock);
    }

    void* GetContext() { return context; }
};

#endif // THREADPOOL_H

//process access
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE                  0x0001
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD              0x0002
#endif
#ifndef PROCESS_SET_SESSIONID
#define PROCESS_SET_SESSIONID              0x0004
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION               0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ                    0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE                   0x0020
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE                 0x0040
#endif
#ifndef PROCESS_CREATE_PROCESS
#define PROCESS_CREATE_PROCESS             0x0080
#endif
#ifndef PROCESS_SET_QUOTA
#define PROCESS_SET_QUOTA                  0x0100
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION            0x0200
#endif
#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION          0x0400
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME             0x0800
#endif

#define STRIPPED_PROCESS_MASK ( \
    PROCESS_TERMINATE |         \
    PROCESS_CREATE_THREAD |     \
    PROCESS_VM_OPERATION |      \
    PROCESS_VM_READ |           \
    PROCESS_VM_WRITE |          \
    PROCESS_DUP_HANDLE |        \
    PROCESS_SET_INFORMATION |   \
    PROCESS_SUSPEND_RESUME      \
)

#define STRIPPED_PROCESS_MASK_INITIAL ( \
    PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE \
)


#define STRIPPED_PROCESS_MASK_AFTER ( \
    PROCESS_TERMINATE |         \
    PROCESS_VM_READ |           \
    PROCESS_DUP_HANDLE |        \
    PROCESS_SET_INFORMATION |   \
    PROCESS_SUSPEND_RESUME      \
)



//thread access
#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE                 0x0001
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME            0x0002
#endif
#ifndef THREAD_GET_CONTEXT
#define THREAD_GET_CONTEXT               0x0008
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT               0x0010
#endif
#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION           0x0020
#endif
#ifndef THREAD_QUERY_INFORMATION
#define THREAD_QUERY_INFORMATION         0x0040
#endif
#ifndef THREAD_SET_THREAD_TOKEN
#define THREAD_SET_THREAD_TOKEN          0x0080
#endif
#ifndef THREAD_IMPERSONATE
#define THREAD_IMPERSONATE               0x0100
#endif
#ifndef THREAD_DIRECT_IMPERSONATION
#define THREAD_DIRECT_IMPERSONATION        0x0200
#endif

#define STRIPPED_THREAD_MASK (  \
    THREAD_TERMINATE |          \
    THREAD_SUSPEND_RESUME |     \
    THREAD_GET_CONTEXT |        \
    THREAD_SET_CONTEXT |        \
    THREAD_SET_INFORMATION |    \
    THREAD_IMPERSONATE |        \
    THREAD_DIRECT_IMPERSONATION \
)

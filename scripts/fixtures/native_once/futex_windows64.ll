; SPDX-FileCopyrightText: The Rust Project Developers
;
; SPDX-License-Identifier: MIT OR Apache-2.0

target triple = "x86_64-pc-windows-msvc"
define internal fastcc void @_RNvMs0_NtNtNtNtCsaxvnbPqUQwF_3std3sys4sync4once5futexNtB5_4Once4call(ptr noundef nonnull align 4 %0, ptr noundef nonnull %1, ptr noalias nofree noundef readonly align 8 captures(none) dereferenceable(40) %2) unnamed_addr personality ptr @__CxxFrameHandler3 {
  %4 = alloca [4 x i8], align 4
  %5 = alloca [8 x i8], align 4
  %6 = load atomic i32, ptr %0 acquire, align 4
  br label %7

7:                                                ; preds = %.backedge, %3
  %8 = phi i32 [ %6, %3 ], [ %.be, %.backedge ]
  %9 = and i32 %8, 3
  %10 = and i32 %8, 4
  switch i32 %9, label %default.unreachable5 [
    i32 0, label %.loopexit
    i32 2, label %25
    i32 3, label %25
    i32 1, label %11
  ]

11:                                               ; preds = %7
  %12 = icmp eq i32 %10, 0
  br i1 %12, label %13, label %17

13:                                               ; preds = %11
  %14 = or disjoint i32 %8, 4
  %15 = cmpxchg weak ptr %0, i32 1, i32 %14 monotonic acquire, align 4
  %16 = extractvalue { i32, i1 } %15, 1
  br i1 %16, label %17, label %29

17:                                               ; preds = %13, %11
  %18 = phi i32 [ %8, %11 ], [ %14, %13 ]
  call void @llvm.lifetime.start.p0(ptr nonnull %4)
  store i32 %18, ptr %4, align 4
  %19 = call noundef i32 @WaitOnAddress(ptr noundef nonnull align 4 %0, ptr noundef nonnull %4, i64 noundef 4, i32 noundef -1)
  %20 = icmp eq i32 %19, 1
  call void @llvm.lifetime.end.p0(ptr nonnull %4)
  br i1 %20, label %23, label %21

21:                                               ; preds = %17
  %22 = call noundef i32 @GetLastError()
  br label %23

23:                                               ; preds = %21, %17
  %24 = load atomic i32, ptr %0 acquire, align 4
  br label %.backedge

25:                                               ; preds = %7, %7
  %26 = or disjoint i32 %10, 1
  %27 = cmpxchg weak ptr %0, i32 %8, i32 %26 acquire acquire, align 4
  %28 = extractvalue { i32, i1 } %27, 1
  br i1 %28, label %32, label %29

29:                                               ; preds = %25, %13
  %30 = phi { i32, i1 } [ %27, %25 ], [ %15, %13 ]
  %31 = extractvalue { i32, i1 } %30, 0
  br label %.backedge

.backedge:                                        ; preds = %29, %23
  %.be = phi i32 [ %31, %29 ], [ %24, %23 ]
  br label %7

default.unreachable5:                             ; preds = %7
  unreachable

.loopexit:                                        ; preds = %7, %50, %45
  ret void

32:                                               ; preds = %25
  %.lcssa7 = phi i32 [ %9, %25 ]
  %33 = icmp eq i32 %.lcssa7, 2
  %34 = zext i1 %33 to i8
  call void @llvm.lifetime.start.p0(ptr nonnull %5)
  store i32 0, ptr %5, align 4
  %35 = getelementptr inbounds nuw i8, ptr %5, i64 4
  store i8 %34, ptr %35, align 4
  %36 = getelementptr inbounds nuw i8, ptr %2, i64 32
  %37 = load ptr, ptr %36, align 8
  invoke void %37(ptr noundef nonnull %1, ptr noundef nonnull align 4 %5)
          to label %45 unwind label %38

38:                                               ; preds = %32
  %39 = cleanuppad within none []
  %40 = atomicrmw xchg ptr %0, i32 2 release, align 4
  %41 = and i32 %40, 4
  %42 = icmp eq i32 %41, 0
  br i1 %42, label %44, label %43

43:                                               ; preds = %38
  call void @WakeByAddressAll(ptr noundef nonnull %0) [ "funclet"(token %39) ]
  br label %44

44:                                               ; preds = %43, %38
  cleanupret from %39 unwind to caller

45:                                               ; preds = %32
  %46 = load i32, ptr %5, align 4
  call void @llvm.lifetime.end.p0(ptr nonnull %5)
  %47 = atomicrmw xchg ptr %0, i32 %46 release, align 4
  %48 = and i32 %47, 4
  %49 = icmp eq i32 %48, 0
  br i1 %49, label %.loopexit, label %50

50:                                               ; preds = %45
  call void @WakeByAddressAll(ptr noundef nonnull %0)
  br label %.loopexit
}

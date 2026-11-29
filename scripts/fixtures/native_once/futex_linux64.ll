; SPDX-FileCopyrightText: The Rust Project Developers
;
; SPDX-License-Identifier: MIT OR Apache-2.0

target triple = "aarch64-unknown-linux-gnu"
define internal fastcc void @_RNvMs0_NtNtNtNtCs5zxP6yxRqCi_3std3sys4sync4once5futexNtB5_4Once4call(ptr noundef nonnull align 4 %0, ptr noundef nonnull %1, ptr noalias nofree noundef readonly align 8 captures(none) dereferenceable(40) %2) unnamed_addr personality ptr @rust_eh_personality {
  %4 = alloca [24 x i8], align 8
  %5 = alloca [8 x i8], align 4
  %6 = load atomic i32, ptr %0 acquire, align 4
  %7 = getelementptr inbounds nuw i8, ptr %4, i64 8
  br label %8

8:                                                ; preds = %.backedge, %3
  %9 = phi i32 [ %6, %3 ], [ %.be, %.backedge ]
  %10 = and i32 %9, 3
  %11 = and i32 %9, 4
  switch i32 %10, label %default.unreachable5 [
    i32 0, label %.loopexit
    i32 2, label %35
    i32 3, label %35
    i32 1, label %12
  ]

12:                                               ; preds = %8
  %13 = icmp eq i32 %11, 0
  br i1 %13, label %14, label %18

14:                                               ; preds = %12
  %15 = or disjoint i32 %9, 4
  %16 = cmpxchg weak ptr %0, i32 1, i32 %15 monotonic acquire, align 4
  %17 = extractvalue { i32, i1 } %16, 1
  br i1 %17, label %18, label %39

18:                                               ; preds = %14, %12
  %19 = phi i32 [ %9, %12 ], [ %15, %14 ]
  call void @llvm.lifetime.start.p0(ptr nonnull %4)
  store i64 0, ptr %4, align 8
  br label %20

20:                                               ; preds = %29, %18
  %21 = load atomic i32, ptr %0 monotonic, align 4
  %22 = icmp eq i32 %21, %19
  br i1 %22, label %23, label %33

23:                                               ; preds = %20
  %24 = load i64, ptr %4, align 8
  %25 = trunc nuw i64 %24 to i1
  %26 = select i1 %25, ptr %7, ptr null
  %27 = call noundef i64 (i64, ...) @syscall(i64 noundef 98, ptr noundef nonnull align 4 %0, i32 noundef 137, i32 noundef %19, ptr noundef %26, ptr noundef null, i32 noundef -1)
  %28 = icmp slt i64 %27, 0
  br i1 %28, label %29, label %33

29:                                               ; preds = %23
  %30 = tail call noundef ptr @__errno_location()
  %31 = load i32, ptr %30, align 4
  %32 = icmp eq i32 %31, 4
  br i1 %32, label %20, label %33

33:                                               ; preds = %29, %23, %20
  call void @llvm.lifetime.end.p0(ptr nonnull %4)
  %34 = load atomic i32, ptr %0 acquire, align 4
  br label %.backedge

35:                                               ; preds = %8, %8
  %36 = or disjoint i32 %11, 1
  %37 = cmpxchg weak ptr %0, i32 %9, i32 %36 acquire acquire, align 4
  %38 = extractvalue { i32, i1 } %37, 1
  br i1 %38, label %42, label %39

39:                                               ; preds = %35, %14
  %40 = phi { i32, i1 } [ %37, %35 ], [ %16, %14 ]
  %41 = extractvalue { i32, i1 } %40, 0
  br label %.backedge

.backedge:                                        ; preds = %39, %33
  %.be = phi i32 [ %41, %39 ], [ %34, %33 ]
  br label %8

default.unreachable5:                             ; preds = %8
  unreachable

.loopexit:                                        ; preds = %8, %60, %55
  ret void

42:                                               ; preds = %35
  %.lcssa7 = phi i32 [ %10, %35 ]
  %43 = icmp eq i32 %.lcssa7, 2
  call void @llvm.lifetime.start.p0(ptr nonnull %5)
  store i32 0, ptr %5, align 4
  %44 = getelementptr inbounds nuw i8, ptr %5, i64 4
  %45 = zext i1 %43 to i8
  store i8 %45, ptr %44, align 4
  %46 = getelementptr inbounds nuw i8, ptr %2, i64 32
  %47 = load ptr, ptr %46, align 8
  invoke void %47(ptr noundef nonnull %1, ptr noundef nonnull align 4 %5)
          to label %55 unwind label %48

48:                                               ; preds = %42
  %49 = landingpad { ptr, i32 }
          cleanup
  %50 = atomicrmw xchg ptr %0, i32 2 release, align 4
  %51 = and i32 %50, 4
  %52 = icmp eq i32 %51, 0
  br i1 %52, label %62, label %53

53:                                               ; preds = %48
  %54 = call noundef i64 (i64, ...) @syscall(i64 noundef 98, ptr noundef nonnull align 4 %0, i32 noundef 129, i32 noundef 2147483647)
  br label %62

55:                                               ; preds = %42
  %56 = load i32, ptr %5, align 4
  call void @llvm.lifetime.end.p0(ptr nonnull %5)
  %57 = atomicrmw xchg ptr %0, i32 %56 release, align 4
  %58 = and i32 %57, 4
  %59 = icmp eq i32 %58, 0
  br i1 %59, label %.loopexit, label %60

60:                                               ; preds = %55
  %61 = call noundef i64 (i64, ...) @syscall(i64 noundef 98, ptr noundef nonnull align 4 %0, i32 noundef 129, i32 noundef 2147483647)
  br label %.loopexit

62:                                               ; preds = %53, %48
  resume { ptr, i32 } %49
}

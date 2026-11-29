; SPDX-FileCopyrightText: The Rust Project Developers
; SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
;
; SPDX-License-Identifier: MIT OR Apache-2.0


target triple = "arm64-apple-macosx11.0.0"

@_RNvNtNtNtCsjSAAZcmtVt9_4core2io5error12os_functions12OS_FUNCTIONS = internal unnamed_addr global ptr @anon.cb4414ef8951032ca77ab1493cc99618.231, align 8, !guid !1569

@anon.a3c0ae59fe5066fdf8029a435549980f.433 = private unnamed_addr constant <{ ptr, [9 x i8], [7 x i8] }> <{ ptr @anon.a3c0ae59fe5066fdf8029a435549980f.432, [9 x i8] c"\1C\00\00\00\00\00\00\00\17", [7 x i8] undef }>, align 8, !guid !1649

@anon.a3c0ae59fe5066fdf8029a435549980f.67 = private unnamed_addr constant [86 x i8] c"a formatting trait implementation returned an error when the underlying stream did not", align 1, !guid !1492

@anon.a3c0ae59fe5066fdf8029a435549980f.69 = private unnamed_addr constant <{ ptr, [16 x i8] }> <{ ptr @anon.a3c0ae59fe5066fdf8029a435549980f.68, [16 x i8] c"L\00\00\00\00\00\00\00\9B\01\00\00\11\00\00\00" }>, align 8, !guid !1494

@anon.a3c0ae59fe5066fdf8029a435549980f.73 = private unnamed_addr constant <{ ptr, [16 x i8], ptr, ptr, ptr }> <{ ptr @_RINvNtCsjSAAZcmtVt9_4core3ptr9drop_glueINtNvNtNtB4_2io5write17default_write_fmt7AdapterINtNtBI_6cursor6CursorQShEEECsi4LIHK2nfKK_3std, [16 x i8] c"\10\00\00\00\00\00\00\00\08\00\00\00\00\00\00\00", ptr @_RNvXNvNtNtCsjSAAZcmtVt9_4core2io5write17default_write_fmtINtB2_7AdapterNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrENtNtB8_3fmt5Write9write_strB1f_, ptr @_RNvYINtNvNtNtCsjSAAZcmtVt9_4core2io5write17default_write_fmt7AdapterNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrENtNtBb_3fmt5Write10write_charB1c_, ptr @_RNvYINtNvNtNtCsjSAAZcmtVt9_4core2io5write17default_write_fmt7AdapterNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrENtNtBb_3fmt5Write9write_fmtB1c_ }>, align 8, !guid !1495

@anon.a3c0ae59fe5066fdf8029a435549980f.79 = private unnamed_addr constant <{ ptr, ptr, ptr }> <{ ptr @_RNvNtNtNtNtCsi4LIHK2nfKK_3std3sys2io5error4unix12format_error, ptr @_RNvNtNtNtNtCsi4LIHK2nfKK_3std3sys2io5error4unix17decode_error_kind, ptr @_RNvNtNtNtNtCsi4LIHK2nfKK_3std3sys2io5error4unix14is_interrupted }>, align 8, !guid !1498

@anon.a3c0ae59fe5066fdf8029a435549980f.864 = private unnamed_addr constant <{ ptr, [16 x i8] }> <{ ptr @anon.a3c0ae59fe5066fdf8029a435549980f.68, [16 x i8] c"L\00\00\00\00\00\00\00\DC\00\00\00$\00\00\00" }>, align 8, !guid !1698

define internal fastcc noundef zeroext i1 @_RNvNtCsjSAAZcmtVt9_4core3fmt5write(ptr noundef nonnull %0, ptr noalias nofree noundef readonly align 8 captures(address, read_provenance) dereferenceable(48) %1, ptr noundef nonnull captures(address, read_provenance) %2, ptr noundef nonnull %3) unnamed_addr #4 !dbg !5163 !guid !5164 {
  %5 = alloca [24 x i8], align 8
  %6 = alloca [24 x i8], align 8
  %7 = ptrtoint ptr %3 to i64
  %8 = and i64 %7, 1
  %9 = icmp eq i64 %8, 0
  br i1 %9, label %10, label %22

10:
  %11 = load i8, ptr %2, align 1
  %12 = icmp eq i8 %11, 0
  br i1 %12, label %.loopexit, label %13

13:
  %14 = getelementptr inbounds nuw i8, ptr %6, i64 16
  %15 = getelementptr inbounds nuw i8, ptr %6, i64 8
  %16 = getelementptr inbounds nuw i8, ptr %1, i64 24
  %17 = load ptr, ptr %16, align 8
  %18 = getelementptr inbounds nuw i8, ptr %5, i64 16
  %19 = getelementptr inbounds nuw i8, ptr %5, i64 20
  %20 = getelementptr inbounds nuw i8, ptr %5, i64 22
  %21 = getelementptr inbounds nuw i8, ptr %5, i64 8
  br label %28

22:
  %23 = lshr i64 %7, 1
  %24 = getelementptr inbounds nuw i8, ptr %1, i64 24
  %25 = load ptr, ptr %24, align 8
  %26 = tail call noundef zeroext i1 %25(ptr noundef nonnull %0, ptr noalias nofree noundef nonnull readonly captures(address, read_provenance) %2, i64 noundef %23)
  br label %.loopexit

.loopexit:
  %27 = phi i1 [ %26, %22 ], [ false, %10 ], [ true, %35 ], [ true, %45 ], [ true, %39 ], [ false, %113 ], [ true, %104 ]
  ret i1 %27

28:
  %29 = phi i8 [ %11, %13 ], [ %116, %113 ]
  %30 = phi ptr [ %2, %13 ], [ %115, %113 ]
  %31 = phi i64 [ 0, %13 ], [ %114, %113 ]
  %32 = getelementptr inbounds nuw i8, ptr %30, i64 1
  %33 = icmp sgt i8 %29, -1
  br i1 %33, label %35, label %34

34:
  switch i8 %29, label %51 [
    i8 -128, label %39
    i8 -64, label %45
  ]

35:
  %36 = zext nneg i8 %29 to i64
  %37 = getelementptr inbounds nuw i8, ptr %32, i64 %36
  %38 = call noundef zeroext i1 %17(ptr noundef nonnull %0, ptr noalias nofree noundef nonnull readonly captures(address, read_provenance) %32, i64 noundef %36)
  br i1 %38, label %.loopexit, label %113

39:
  %40 = load i16, ptr %32, align 1
  %41 = zext i16 %40 to i64
  %42 = getelementptr inbounds nuw i8, ptr %30, i64 3
  %43 = getelementptr inbounds nuw i8, ptr %42, i64 %41
  %44 = call noundef zeroext i1 %17(ptr noundef nonnull %0, ptr noalias nofree noundef nonnull readonly captures(address, read_provenance) %42, i64 noundef %41)
  br i1 %44, label %.loopexit, label %113

45:
  %46 = getelementptr inbounds nuw [16 x i8], ptr %3, i64 %31
  call void @llvm.lifetime.start.p0(ptr nonnull %6)
  store i64 1610612768, ptr %14, align 8
  store ptr %0, ptr %6, align 8
  store ptr %1, ptr %15, align 8
  %47 = load ptr, ptr %46, align 8
  %48 = getelementptr inbounds nuw i8, ptr %46, i64 8
  %49 = load ptr, ptr %48, align 8
  %50 = call noundef zeroext i1 %49(ptr noundef nonnull %47, ptr noalias nofree noundef nonnull align 8 dereferenceable(24) %6)
  call void @llvm.lifetime.end.p0(ptr nonnull %6)
  br i1 %50, label %.loopexit, label %55

51:
  %52 = icmp samesign ugt i8 %29, -64
  call void @llvm.assume(i1 %52)
  %53 = and i8 %29, 1
  %54 = icmp eq i8 %53, 0
  br i1 %54, label %60, label %57

55:
  %56 = add i64 %31, 1
  br label %113

57:
  %58 = load i32, ptr %32, align 1
  %59 = getelementptr inbounds nuw i8, ptr %30, i64 5
  br label %60

60:
  %61 = phi i32 [ 1610612768, %51 ], [ %58, %57 ]
  %62 = phi ptr [ %32, %51 ], [ %59, %57 ]
  %63 = and i8 %29, 2
  %64 = icmp eq i8 %63, 0
  br i1 %64, label %68, label %65

65:
  %66 = load i16, ptr %62, align 1
  %67 = getelementptr inbounds nuw i8, ptr %62, i64 2
  br label %68

68:
  %69 = phi i16 [ 0, %60 ], [ %66, %65 ]
  %70 = phi ptr [ %62, %60 ], [ %67, %65 ]
  %71 = and i8 %29, 4
  %72 = icmp eq i8 %71, 0
  br i1 %72, label %76, label %73

73:
  %74 = load i16, ptr %70, align 1
  %75 = getelementptr inbounds nuw i8, ptr %70, i64 2
  br label %76

76:
  %77 = phi i16 [ 0, %68 ], [ %74, %73 ]
  %78 = phi ptr [ %70, %68 ], [ %75, %73 ]
  %79 = and i8 %29, 8
  %80 = icmp eq i8 %79, 0
  br i1 %80, label %85, label %81

81:
  %82 = load i16, ptr %78, align 1
  %83 = zext i16 %82 to i64
  %84 = getelementptr inbounds nuw i8, ptr %78, i64 2
  br label %85

85:
  %86 = phi i64 [ %31, %76 ], [ %83, %81 ]
  %87 = phi ptr [ %78, %76 ], [ %84, %81 ]
  %88 = and i8 %29, 16
  %89 = icmp eq i8 %88, 0
  br i1 %89, label %95, label %90

90:
  %91 = zext i16 %69 to i64
  %92 = getelementptr inbounds nuw [16 x i8], ptr %3, i64 %91
  %93 = getelementptr inbounds nuw i8, ptr %92, i64 8
  %94 = load i16, ptr %93, align 8
  br label %95

95:
  %96 = phi i16 [ %69, %85 ], [ %94, %90 ]
  %97 = and i8 %29, 32
  %98 = icmp eq i8 %97, 0
  br i1 %98, label %104, label %99

99:
  %100 = zext i16 %77 to i64
  %101 = getelementptr inbounds nuw [16 x i8], ptr %3, i64 %100
  %102 = getelementptr inbounds nuw i8, ptr %101, i64 8
  %103 = load i16, ptr %102, align 8
  br label %104

104:
  %105 = phi i16 [ %77, %95 ], [ %103, %99 ]
  %106 = getelementptr inbounds nuw [16 x i8], ptr %3, i64 %86
  call void @llvm.lifetime.start.p0(ptr nonnull %5)
  store i32 %61, ptr %18, align 8
  store i16 %96, ptr %19, align 4
  store i16 %105, ptr %20, align 2
  store ptr %0, ptr %5, align 8
  store ptr %1, ptr %21, align 8
  %107 = load ptr, ptr %106, align 8
  %108 = getelementptr inbounds nuw i8, ptr %106, i64 8
  %109 = load ptr, ptr %108, align 8
  %110 = call noundef zeroext i1 %109(ptr noundef nonnull %107, ptr noalias nofree noundef nonnull align 8 dereferenceable(24) %5)
  call void @llvm.lifetime.end.p0(ptr nonnull %5)
  br i1 %110, label %.loopexit, label %111

111:
  %112 = add i64 %86, 1
  br label %113

113:
  %114 = phi i64 [ %31, %35 ], [ %112, %111 ], [ %31, %39 ], [ %56, %55 ]
  %115 = phi ptr [ %37, %35 ], [ %87, %111 ], [ %43, %39 ], [ %32, %55 ]
  %116 = load i8, ptr %115, align 1
  %117 = icmp eq i8 %116, 0
  br i1 %117, label %.loopexit, label %28
}

define internal noundef ptr @_RNvYNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrNtNtNtCsjSAAZcmtVt9_4core2io5write5Write9write_fmtBa_(ptr noalias nofree noundef nonnull %0, ptr noundef nonnull captures(address, read_provenance) %1, ptr noundef nonnull %2) unnamed_addr #4 personality ptr @rust_eh_personality !dbg !215038 !guid !215042 {
  %4 = alloca [16 x i8], align 8
  %5 = ptrtoint ptr %2 to i64
  %6 = trunc i64 %5 to i1
  %7 = tail call i1 @llvm.is.constant.i1(i1 %6)
  %8 = and i1 %7, %6
  br i1 %8, label %9, label %12

9:
  %10 = lshr i64 %5, 1

  %11 = tail call noundef ptr @_RNvYNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrNtNtNtCsjSAAZcmtVt9_4core2io5write5Write9write_allBa_(ptr noalias nofree nonnull poison, ptr noalias nofree noundef nonnull readonly captures(address, read_provenance) %1, i64 noundef %10)
  br label %40

12:
  call void @llvm.lifetime.start.p0(ptr nonnull %4)
  store ptr %0, ptr %4, align 8
  %13 = getelementptr inbounds nuw i8, ptr %4, i64 8
  store ptr null, ptr %13, align 8

  %14 = invoke fastcc noundef zeroext i1 @_RNvNtCsjSAAZcmtVt9_4core3fmt5write(ptr noundef nonnull %4, ptr noalias nofree noundef readonly align 8 captures(address, read_provenance) dereferenceable(48) @anon.a3c0ae59fe5066fdf8029a435549980f.73, ptr noundef nonnull %1, ptr noundef nonnull %2)
          to label %17 unwind label %15

15:
  %16 = landingpad { ptr, i32 }
          cleanup

  invoke void @_RINvNtCsjSAAZcmtVt9_4core3ptr9drop_glueINtNvNtNtB4_2io5write17default_write_fmt7AdapterINtNtBI_6cursor6CursorQShEEECsi4LIHK2nfKK_3std(ptr noalias nofree noundef nonnull align 8 dereferenceable(16) %4)
          to label %37 unwind label %35

17:
  %18 = load ptr, ptr %13, align 8
  %19 = icmp eq ptr %18, null
  br i1 %14, label %20, label %21

20:
  br i1 %19, label %33, label %38

21:
  br i1 %19, label %38, label %22

22:
  %23 = ptrtoint ptr %18 to i64
  %24 = and i64 %23, 3
  switch i64 %24, label %default.unreachable2 [
    i64 2, label %38
    i64 3, label %25
    i64 0, label %38
    i64 1, label %29
  ]

default.unreachable2:
  unreachable

25:
  %26 = icmp ult ptr %18, inttoptr (i64 188978561024 to ptr)
  %27 = and i64 %23, 1095216660480
  %28 = icmp ne i64 %27, 1095216660480
  call void @llvm.assume(i1 %26)
  call void @llvm.assume(i1 %28)
  br label %38

29:
  %30 = getelementptr i8, ptr %18, i64 -1
  call void @llvm.assume(i1 true) [ "nonnull"(ptr %30) ]
  %31 = getelementptr i8, ptr %18, i64 23
  %32 = load ptr, ptr %31, align 8
  call void %32(ptr noundef nonnull %30)
  br label %38

33:

  invoke fastcc void @_RNvNtCsjSAAZcmtVt9_4core9panicking9panic_fmt(ptr noundef nonnull @anon.a3c0ae59fe5066fdf8029a435549980f.67, ptr noundef nonnull inttoptr (i64 173 to ptr), ptr noalias nofree noundef readonly align 8 captures(address, read_provenance) dereferenceable(24) @anon.a3c0ae59fe5066fdf8029a435549980f.69)
          to label %34 unwind label %15

34:
  unreachable

35:
  %36 = landingpad { ptr, i32 }
          filter [0 x ptr] zeroinitializer

  call fastcc void @_RNvNtCsjSAAZcmtVt9_4core9panicking16panic_in_cleanup()
  unreachable

37:
  resume { ptr, i32 } %16

38:
  %39 = phi ptr [ %18, %20 ], [ null, %21 ], [ null, %29 ], [ null, %25 ], [ null, %22 ], [ null, %22 ]
  call void @llvm.lifetime.end.p0(ptr nonnull %4)
  br label %40

40:
  %41 = phi ptr [ %11, %9 ], [ %39, %38 ]
  ret ptr %41
}

define internal void @_RINvNtCsjSAAZcmtVt9_4core3ptr9drop_glueINtNvNtNtB4_2io5write17default_write_fmt7AdapterINtNtBI_6cursor6CursorQShEEECsi4LIHK2nfKK_3std(ptr noalias nofree noundef readonly align 8 captures(none) dereferenceable(16) %0) unnamed_addr #4 personality ptr @rust_eh_personality !dbg !267502 !guid !267503 {
  %2 = getelementptr inbounds nuw i8, ptr %0, i64 8
  %3 = load ptr, ptr %2, align 8
  %4 = icmp eq ptr %3, null
  br i1 %4, label %16, label %5

5:
  %6 = ptrtoint ptr %3 to i64
  %7 = and i64 %6, 3
  switch i64 %7, label %default.unreachable2 [
    i64 2, label %16
    i64 3, label %8
    i64 0, label %16
    i64 1, label %12
  ]

default.unreachable2:
  unreachable

8:
  %9 = icmp ult ptr %3, inttoptr (i64 188978561024 to ptr)
  %10 = and i64 %6, 1095216660480
  %11 = icmp ne i64 %10, 1095216660480
  tail call void @llvm.assume(i1 %9)
  tail call void @llvm.assume(i1 %11)
  br label %16

12:
  %13 = getelementptr i8, ptr %3, i64 -1
  call void @llvm.assume(i1 true) [ "nonnull"(ptr %13) ]
  %14 = getelementptr i8, ptr %3, i64 23
  %15 = load ptr, ptr %14, align 8
  tail call void %15(ptr noundef nonnull %13)
  br label %16

16:
  ret void
}

define internal noundef ptr @_RNvYNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrNtNtNtCsjSAAZcmtVt9_4core2io5write5Write9write_allBa_(ptr noalias nofree nonnull readnone captures(none) %0, ptr noalias nofree noundef nonnull readonly captures(none) %1, i64 noundef range(i64 0, -9223372036854775808) %2) unnamed_addr #4 personality ptr @rust_eh_personality !dbg !267981 !guid !267982 {
  %4 = icmp eq i64 %2, 0
  br i1 %4, label %.split.loop.exit13, label %.preheader

.preheader:
  %5 = phi ptr [ %32, %31 ], [ %1, %3 ]
  %6 = phi i64 [ %33, %31 ], [ %2, %3 ]
  %7 = tail call i64 @llvm.umin.i64(i64 range(i64 0, -9223372036854775808) %6, i64 2147483647)
  %8 = tail call noundef i64 @write(i32 noundef 2, ptr noundef nonnull readonly %5, i64 noundef %7)
  switch i64 %8, label %20 [
    i64 -1, label %9
    i64 0, label %.split.loop.exit13
  ]

9:
  %10 = tail call noundef ptr @__error()
  %11 = load i32, ptr %10, align 4
  %12 = load atomic ptr, ptr @_RNvNtNtNtCsjSAAZcmtVt9_4core2io5error12os_functions12OS_FUNCTIONS monotonic, align 8
  %13 = icmp eq ptr %12, @anon.a3c0ae59fe5066fdf8029a435549980f.79
  br i1 %13, label %15, label %14

14:
  store atomic ptr @anon.a3c0ae59fe5066fdf8029a435549980f.79, ptr @_RNvNtNtNtCsjSAAZcmtVt9_4core2io5error12os_functions12OS_FUNCTIONS monotonic, align 8
  br label %15

15:
  %16 = load atomic ptr, ptr @_RNvNtNtNtCsjSAAZcmtVt9_4core2io5error12os_functions12OS_FUNCTIONS monotonic, align 8
  %17 = getelementptr inbounds nuw i8, ptr %16, i64 16
  %18 = load ptr, ptr %17, align 8
  %19 = call noundef zeroext i1 %18(i32 noundef %11)
  br i1 %19, label %31, label %.split.loop.exit

20:
  %21 = icmp ugt i64 %8, %6
  br i1 %21, label %26, label %27

.split.loop.exit:
  %.lcssa = phi i32 [ %11, %15 ]
  %22 = sext i32 %.lcssa to i64
  %23 = shl nsw i64 %22, 32
  %24 = or disjoint i64 %23, 2
  %25 = inttoptr i64 %24 to ptr
  br label %.split.loop.exit13

26:
  %.lcssa41 = phi i64 [ %6, %20 ]
  %.lcssa38 = phi i64 [ %8, %20 ]

  tail call fastcc void @_RNvNtNtCsjSAAZcmtVt9_4core5slice5index16slice_index_fail(i64 noundef %.lcssa38, i64 noundef %.lcssa41, i64 noundef %.lcssa41, ptr noalias nofree noundef readonly align 8 captures(address, read_provenance) dereferenceable(24) @anon.a3c0ae59fe5066fdf8029a435549980f.864)
  unreachable

27:
  %28 = sub nuw nsw i64 %6, %8
  %29 = getelementptr inbounds nuw i8, ptr %5, i64 %8
  br label %31

.split.loop.exit13:
  %30 = phi ptr [ %25, %.split.loop.exit ], [ null, %3 ], [ null, %31 ], [ @anon.a3c0ae59fe5066fdf8029a435549980f.433, %.preheader ]
  ret ptr %30

31:
  %32 = phi ptr [ %29, %27 ], [ %5, %15 ]
  %33 = phi i64 [ %28, %27 ], [ %6, %15 ]
  %34 = icmp eq i64 %33, 0
  br i1 %34, label %.split.loop.exit13, label %.preheader
}

define internal noundef zeroext i1 @_RNvXNvNtNtCsjSAAZcmtVt9_4core2io5write17default_write_fmtINtB2_7AdapterNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrENtNtB8_3fmt5Write9write_strB1f_(ptr noalias nofree noundef align 8 captures(none) dereferenceable(16) %0, ptr noalias nofree noundef nonnull readonly captures(none) %1, i64 noundef %2) unnamed_addr #4 personality ptr @rust_eh_personality !dbg !268572 !guid !268573 {

  %4 = tail call noundef ptr @_RNvYNtNtNtNtCsi4LIHK2nfKK_3std3sys5stdio4unix6StderrNtNtNtCsjSAAZcmtVt9_4core2io5write5Write9write_allBa_(ptr noalias nofree nonnull poison, ptr noalias nofree noundef nonnull readonly captures(address, read_provenance) %1, i64 noundef %2)
  %5 = icmp ne ptr %4, null
  br i1 %5, label %6, label %21

6:
  %7 = getelementptr inbounds nuw i8, ptr %0, i64 8
  %8 = load ptr, ptr %7, align 8
  %9 = icmp eq ptr %8, null
  br i1 %9, label %_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit, label %10

10:
  %11 = ptrtoint ptr %8 to i64
  %12 = and i64 %11, 3
  switch i64 %12, label %default.unreachable4 [
    i64 2, label %_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit
    i64 3, label %13
    i64 0, label %_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit
    i64 1, label %17
  ]

default.unreachable4:
  unreachable

13:
  %14 = icmp ult ptr %8, inttoptr (i64 188978561024 to ptr)
  %15 = and i64 %11, 1095216660480
  %16 = icmp ne i64 %15, 1095216660480
  tail call void @llvm.assume(i1 %14)
  tail call void @llvm.assume(i1 %16)
  br label %_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit

17:
  %18 = getelementptr i8, ptr %8, i64 -1
  call void @llvm.assume(i1 true) [ "nonnull"(ptr %18) ]
  %19 = getelementptr i8, ptr %8, i64 23
  %20 = load ptr, ptr %19, align 8
  invoke void %20(ptr noundef nonnull %18)
          to label %_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit unwind label %22

21:
  ret i1 %5

22:
  %23 = landingpad { ptr, i32 }
          cleanup
  store ptr %4, ptr %7, align 8
  resume { ptr, i32 } %23

_RNvXsd_NtNtCsjSAAZcmtVt9_4core2io5errorNtB5_11CustomOwnerNtNtNtB9_3ops4drop4Drop4drop.exit:
  store ptr %4, ptr %7, align 8
  br label %21
}

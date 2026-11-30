; SPDX-FileCopyrightText: The Rust Project Developers
;
; SPDX-License-Identifier: MIT OR Apache-2.0

define noundef range(i32 2, 9) i32 @rust_eh_personality(i32 noundef %0, i32 noundef %1, i64 %2, ptr noundef %3, ptr noundef %4) unnamed_addr personality ptr @rust_eh_personality {
  %6 = alloca [8 x i8], align 8
  %7 = alloca [8 x i8], align 8
  %8 = alloca [8 x i8], align 8
  %9 = alloca [4 x i8], align 4
  %10 = alloca [8 x i8], align 8
  %11 = icmp eq i32 %0, 1
  br i1 %11, label %12, label %211

12:                                               ; preds = %5
  call void @llvm.lifetime.start.p0(ptr nonnull %10)
  store ptr %4, ptr %10, align 8
  %13 = tail call noundef ptr @_Unwind_GetLanguageSpecificData(ptr noundef %4)
  call void @llvm.lifetime.start.p0(ptr nonnull %9)
  store i32 0, ptr %9, align 4
  %14 = call noundef ptr @_Unwind_GetIPInfo(ptr noundef %4, ptr noundef nonnull %9)
  %15 = load i32, ptr %9, align 4
  %16 = icmp eq i32 %15, 0
  %17 = sext i1 %16 to i64
  %18 = getelementptr i8, ptr %14, i64 %17
  %19 = call noundef ptr @_Unwind_GetRegionStart(ptr noundef %4)
  call void @llvm.lifetime.start.p0(ptr nonnull %8)
  store ptr %10, ptr %8, align 8
  call void @llvm.lifetime.start.p0(ptr nonnull %7)
  store ptr %10, ptr %7, align 8
  %20 = icmp eq ptr %13, null
  br i1 %20, label %196, label %21

21:                                               ; preds = %12
  call void @llvm.lifetime.start.p0(ptr nonnull %6)
  %22 = load i8, ptr %13, align 1
  %23 = getelementptr inbounds nuw i8, ptr %13, i64 1
  store ptr %23, ptr %6, align 8
  %24 = icmp eq i8 %22, -1
  br i1 %24, label %66, label %25

25:                                               ; preds = %21
  call void @llvm.experimental.noalias.scope.decl(metadata !142839)
  %26 = lshr i8 %22, 4
  %27 = and i8 %26, 7
  switch i8 %27, label %192 [
    i8 0, label %51
    i8 1, label %45
    i8 4, label %28
    i8 2, label %31
    i8 3, label %30
    i8 5, label %39
  ]

28:                                               ; preds = %25
  %29 = icmp eq ptr %19, null
  br i1 %29, label %192, label %45

30:                                               ; preds = %25
  br label %31

31:                                               ; preds = %30, %25
  %32 = phi ptr [ @anon.29e9946f828df83649ac46262afae060.404, %30 ], [ @anon.29e9946f828df83649ac46262afae060.403, %25 ]
  %33 = phi ptr [ %7, %30 ], [ %8, %25 ]
  %34 = getelementptr inbounds nuw i8, ptr %32, i64 40
  %35 = load ptr, ptr %34, align 8
  %36 = invoke noundef ptr %35(ptr noundef nonnull %33)
          to label %37 unwind label %190

37:                                               ; preds = %31
  %38 = icmp eq ptr %36, null
  br i1 %38, label %51, label %45

39:                                               ; preds = %25
  %40 = ptrtoint ptr %23 to i64
  %41 = add i64 %40, 7
  %42 = and i64 %41, -8
  %43 = sub i64 %42, %40
  %44 = getelementptr i8, ptr %23, i64 %43
  br label %51

45:                                               ; preds = %37, %28, %25
  %46 = phi ptr [ %36, %37 ], [ %19, %28 ], [ %23, %25 ]
  %47 = and i8 %22, 15
  %48 = call fastcc { i64, i64 } @_RNvNtNtNtNtCsjPaSTdtKURI_3std3sys11personality5dwarf2eh19read_encoded_offset(ptr noalias nofree noundef nonnull align 8 dereferenceable(8) %6, i8 noundef %47)
  %49 = extractvalue { i64, i64 } %48, 0
  %50 = trunc nuw i64 %49 to i1
  br i1 %50, label %192, label %55

51:                                               ; preds = %39, %37, %25
  %52 = phi ptr [ %44, %39 ], [ %23, %37 ], [ %23, %25 ]
  %53 = and i8 %22, 15
  %54 = icmp eq i8 %53, 0
  br i1 %54, label %61, label %192

55:                                               ; preds = %45
  %56 = extractvalue { i64, i64 } %48, 1
  %57 = getelementptr i8, ptr %46, i64 %56
  br label %58

58:                                               ; preds = %61, %55
  %59 = phi ptr [ %62, %61 ], [ %57, %55 ]
  %60 = icmp sgt i8 %22, -1
  br i1 %60, label %66, label %64

61:                                               ; preds = %51
  %62 = load ptr, ptr %52, align 1
  %63 = getelementptr inbounds nuw i8, ptr %52, i64 8
  store ptr %63, ptr %6, align 8
  br label %58

64:                                               ; preds = %58
  %65 = load ptr, ptr %59, align 8
  br label %66

66:                                               ; preds = %64, %58, %21
  %67 = phi ptr [ %19, %21 ], [ %59, %58 ], [ %65, %64 ]
  %68 = load ptr, ptr %6, align 8
  %69 = load i8, ptr %68, align 1
  %70 = getelementptr inbounds nuw i8, ptr %68, i64 1
  %71 = icmp eq i8 %69, -1
  br i1 %71, label %72, label %76

72:                                               ; preds = %76, %66
  %73 = phi ptr [ %70, %66 ], [ %79, %76 ]
  %74 = load i8, ptr %73, align 1
  %75 = getelementptr inbounds nuw i8, ptr %73, i64 1
  br label %81

76:                                               ; preds = %76, %66
  %77 = phi ptr [ %79, %76 ], [ %70, %66 ]
  %78 = load i8, ptr %77, align 1
  %79 = getelementptr inbounds nuw i8, ptr %77, i64 1
  %80 = icmp sgt i8 %78, -1
  br i1 %80, label %72, label %76

81:                                               ; preds = %81, %72
  %82 = phi ptr [ %75, %72 ], [ %86, %81 ]
  %83 = phi i64 [ 0, %72 ], [ %91, %81 ]
  %84 = phi i64 [ 0, %72 ], [ %92, %81 ]
  %85 = load i8, ptr %82, align 1
  %86 = getelementptr inbounds nuw i8, ptr %82, i64 1
  %87 = and i8 %85, 127
  %88 = zext nneg i8 %87 to i64
  %89 = and i64 %84, 63
  %90 = shl i64 %88, %89
  %91 = or i64 %90, %83
  %92 = add i64 %84, 7
  %93 = icmp sgt i8 %85, -1
  br i1 %93, label %94, label %81

94:                                               ; preds = %81
  store ptr %86, ptr %6, align 8
  %95 = getelementptr inbounds nuw i8, ptr %86, i64 %91
  br label %96

96:                                               ; preds = %131, %94
  %97 = phi ptr [ %120, %131 ], [ %86, %94 ]
  %98 = icmp ult ptr %97, %95
  br i1 %98, label %99, label %193

99:                                               ; preds = %96
  %100 = call fastcc { i64, i64 } @_RNvNtNtNtNtCsjPaSTdtKURI_3std3sys11personality5dwarf2eh19read_encoded_offset(ptr noalias nofree noundef align 8 dereferenceable(8) %6, i8 noundef %74)
  %101 = extractvalue { i64, i64 } %100, 0
  %102 = extractvalue { i64, i64 } %100, 1
  %103 = trunc nuw i64 %101 to i1
  br i1 %103, label %192, label %104

104:                                              ; preds = %99
  %105 = call fastcc { i64, i64 } @_RNvNtNtNtNtCsjPaSTdtKURI_3std3sys11personality5dwarf2eh19read_encoded_offset(ptr noalias nofree noundef align 8 dereferenceable(8) %6, i8 noundef %74)
  %106 = extractvalue { i64, i64 } %105, 0
  %107 = extractvalue { i64, i64 } %105, 1
  %108 = trunc nuw i64 %106 to i1
  br i1 %108, label %192, label %109

109:                                              ; preds = %104
  %110 = call fastcc { i64, i64 } @_RNvNtNtNtNtCsjPaSTdtKURI_3std3sys11personality5dwarf2eh19read_encoded_offset(ptr noalias nofree noundef align 8 dereferenceable(8) %6, i8 noundef %74)
  %111 = extractvalue { i64, i64 } %110, 0
  %112 = trunc nuw i64 %111 to i1
  br i1 %112, label %192, label %113

113:                                              ; preds = %109
  %114 = load ptr, ptr %6, align 8
  br label %115

115:                                              ; preds = %115, %113
  %116 = phi ptr [ %120, %115 ], [ %114, %113 ]
  %117 = phi i64 [ %125, %115 ], [ 0, %113 ]
  %118 = phi i64 [ %126, %115 ], [ 0, %113 ]
  %119 = load i8, ptr %116, align 1
  %120 = getelementptr inbounds nuw i8, ptr %116, i64 1
  %121 = and i8 %119, 127
  %122 = zext nneg i8 %121 to i64
  %123 = and i64 %118, 63
  %124 = shl i64 %122, %123
  %125 = or i64 %124, %117
  %126 = add i64 %118, 7
  %127 = icmp sgt i8 %119, -1
  br i1 %127, label %128, label %115

128:                                              ; preds = %115
  store ptr %120, ptr %6, align 8
  %129 = getelementptr i8, ptr %19, i64 %102
  %130 = icmp ult ptr %18, %129
  br i1 %130, label %193, label %131

131:                                              ; preds = %128
  %132 = getelementptr i8, ptr %129, i64 %107
  %133 = icmp ult ptr %18, %132
  br i1 %133, label %134, label %96

134:                                              ; preds = %131
  %135 = extractvalue { i64, i64 } %110, 1
  %136 = icmp eq i64 %135, 0
  br i1 %136, label %193, label %137

137:                                              ; preds = %134
  %138 = getelementptr i8, ptr %67, i64 %135
  %139 = icmp eq i64 %125, 0
  br i1 %139, label %193, label %140

140:                                              ; preds = %137
  %141 = getelementptr i8, ptr %95, i64 %125
  %142 = getelementptr i8, ptr %141, i64 -1
  br label %143

143:                                              ; preds = %143, %140
  %144 = phi ptr [ %142, %140 ], [ %148, %143 ]
  %145 = phi i64 [ 0, %140 ], [ %154, %143 ]
  %146 = phi i32 [ 0, %140 ], [ %155, %143 ]
  %147 = load i8, ptr %144, align 1
  %148 = getelementptr inbounds nuw i8, ptr %144, i64 1
  %149 = and i8 %147, 127
  %150 = zext nneg i8 %149 to i64
  %151 = and i32 %146, 63
  %152 = zext nneg i32 %151 to i64
  %153 = shl i64 %150, %152
  %154 = or i64 %153, %145
  %155 = add i32 %146, 7
  %156 = icmp sgt i8 %147, -1
  br i1 %156, label %157, label %143

157:                                              ; preds = %143
  br label %158

158:                                              ; preds = %158, %157
  %159 = phi ptr [ %163, %158 ], [ %148, %157 ]
  %160 = phi i64 [ %169, %158 ], [ 0, %157 ]
  %161 = phi i32 [ %170, %158 ], [ 0, %157 ]
  %162 = load i8, ptr %159, align 1
  %163 = getelementptr inbounds nuw i8, ptr %159, i64 1
  %164 = and i8 %162, 127
  %165 = zext nneg i8 %164 to i64
  %166 = and i32 %161, 63
  %167 = zext nneg i32 %166 to i64
  %168 = shl i64 %165, %167
  %169 = or i64 %168, %160
  %170 = add i32 %161, 7
  %171 = icmp sgt i8 %162, -1
  br i1 %171, label %172, label %158

172:                                              ; preds = %158
  %173 = icmp ugt i32 %155, 63
  %174 = icmp samesign ult i8 %147, 64
  %175 = or i1 %173, %174
  %176 = zext nneg i32 %155 to i64
  %177 = shl nsw i64 -1, %176
  %178 = select i1 %175, i64 0, i64 %177
  %179 = or i64 %154, %178
  %180 = icmp ugt i32 %170, 63
  %181 = icmp samesign ult i8 %162, 64
  %182 = or i1 %180, %181
  %183 = icmp eq i64 %169, 0
  %184 = and i1 %182, %183
  br i1 %184, label %185, label %193

185:                                              ; preds = %172
  %186 = icmp eq i64 %179, 0
  br i1 %186, label %193, label %187

187:                                              ; preds = %185
  %188 = icmp sgt i64 %179, 0
  %189 = select i1 %188, i64 2, i64 3
  br label %193

190:                                              ; preds = %31
  %191 = landingpad { ptr, i32 }
          filter [0 x ptr] zeroinitializer
  call void @_RNvNtCs25zxrg8kZAJ_4core9panicking19panic_cannot_unwind()
  unreachable

192:                                              ; preds = %109, %104, %99, %51, %45, %28, %25
  call void @llvm.lifetime.end.p0(ptr nonnull %6)
  call void @llvm.lifetime.end.p0(ptr nonnull %7)
  call void @llvm.lifetime.end.p0(ptr nonnull %8)
  call void @llvm.lifetime.end.p0(ptr nonnull %9)
  call void @llvm.lifetime.end.p0(ptr nonnull %10)
  br label %211

193:                                              ; preds = %187, %185, %172, %137, %134, %128, %96
  %194 = phi ptr [ %138, %137 ], [ undef, %134 ], [ %138, %172 ], [ %138, %185 ], [ %138, %187 ], [ undef, %96 ], [ undef, %128 ]
  %195 = phi i64 [ 1, %137 ], [ 0, %134 ], [ 2, %172 ], [ 1, %185 ], [ %189, %187 ], [ 4, %96 ], [ 4, %128 ]
  call void @llvm.lifetime.end.p0(ptr nonnull %6)
  br label %196

196:                                              ; preds = %193, %12
  %197 = phi i64 [ %195, %193 ], [ 0, %12 ]
  %198 = phi ptr [ %194, %193 ], [ undef, %12 ]
  call void @llvm.lifetime.end.p0(ptr nonnull %7)
  call void @llvm.lifetime.end.p0(ptr nonnull %8)
  call void @llvm.lifetime.end.p0(ptr nonnull %9)
  call void @llvm.lifetime.end.p0(ptr nonnull %10)
  %199 = and i32 %1, 1
  %200 = icmp eq i32 %199, 0
  br i1 %200, label %201, label %202

201:                                              ; preds = %196
  switch i64 %197, label %203 [
    i64 0, label %211
    i64 1, label %208
    i64 2, label %208
    i64 3, label %204
    i64 4, label %207
  ]

202:                                              ; preds = %196
  switch i64 %197, label %203 [
    i64 0, label %211
    i64 1, label %211
    i64 2, label %209
    i64 3, label %209
    i64 4, label %210
  ]

203:                                              ; preds = %202, %201
  unreachable

204:                                              ; preds = %201
  %205 = and i32 %1, 8
  %206 = icmp eq i32 %205, 0
  br i1 %206, label %208, label %211

207:                                              ; preds = %201
  br label %211

208:                                              ; preds = %204, %201, %201
  call void @_Unwind_SetGR(ptr noundef %4, i32 noundef 0, ptr noundef %3)
  call void @_Unwind_SetGR(ptr noundef %4, i32 noundef 1, ptr noundef null)
  call void @_Unwind_SetIP(ptr noundef %4, ptr noundef %198)
  br label %211

209:                                              ; preds = %202, %202
  br label %211

210:                                              ; preds = %202
  br label %211

211:                                              ; preds = %210, %209, %208, %207, %204, %202, %202, %201, %192, %5
  %212 = phi i32 [ 3, %5 ], [ 3, %192 ], [ 7, %208 ], [ 8, %201 ], [ 2, %207 ], [ 8, %204 ], [ 6, %209 ], [ 3, %210 ], [ 8, %202 ], [ 8, %202 ]
  ret i32 %212
}

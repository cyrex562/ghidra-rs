
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF func body range[0]: {@address 0x401341 00401341} (333 bytes)
   DWARF func body range[1]: {@address 0x4014a0 004014a0} (2894 bytes)
   DWARF: {@address 0x4014a0 main} disjoint block 1 */

int main(int argc,char **argv)

{
  char cVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  undefined8 uVar9;
  Shape *pSVar10;
  Shape *pSVar11;
  long lVar12;
  size_t sVar13;
  int *piVar14;
  long *plVar15;
  int *piVar16;
  long *plVar17;
  long lVar18;
  Widget *this;
  char *__s;
  size_t sVar19;
  void *__dest;
  uint uVar20;
  int iVar21;
  int iVar22;
  uint uVar23;
  int iVar24;
  int iVar25;
  uint uVar26;
  Shape **ppSVar27;
  undefined1 *puVar28;
  int iVar29;
  size_t __n;
  Shape *pSVar30;
  void *__src;
  int iVar31;
  Shape **ppSVar32;
  long lVar33;
  ulong uVar34;
  long in_FS_OFFSET;
  undefined1 auVar35 [16];
  int *local_1e0;
  int local_1d4;
  int local_1d0;
  int local_1a4;
  int local_198;
  int local_180;
  void *local_178;
  int *local_170;
  int *local_168;
  string d;
  Shape *shapes [3];
  Shape *local_120;
  char __digits [201];
  
                    /* Unresolved local var: char * __end@[???]
                       Unresolved local var: size_type __dnew@[???]
                       Unresolved local var: _Guard __guard@[???] */
                    /* Unresolved local var: bool __neg@[???]
                       Unresolved local var: uint __uval@[???]
                       Unresolved local var: uint __len@[???]
                       Unresolved local var: string __str@[???]
                       Unresolved local var: char * __p@[???]
                       Unresolved local var: _Terminator __term@[???]
                       Unresolved local var: ulong __r@[???] */
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  iVar5 = argc + 1;
  geo::Shape::live_count = geo::Shape::live_count + 2;
  uVar7 = -argc;
  if (-argc < 0) {
    uVar7 = argc;
  }
  d.field_2._M_allocated_capacity._0_2_ = 0x3d6e;
  d._M_string_length = 2;
  __src = (void *)(ulong)((uint)argc >> 0x1f);
  d.field_2._M_local_buf[2] = '\0';
  d._M_dataplus._M_p = (pointer)&d.field_2;
                    /* Unresolved local var: uint __n@[???]
                       Unresolved local var: uint __b2@[???]
                       Unresolved local var: uint __b3@[???]
                       Unresolved local var: ulong __b4@[???] */
  if (uVar7 < 10) {
    shapes[0] = (Shape *)(shapes + 2);
    pSVar10 = (Shape *)(ulong)(-(argc >> 0x1f) + 1);
    shapes[2] = (Shape *)((ulong)shapes[2]._1_7_ << 8);
    shapes[1] = (Shape *)0x0;
    std::__cxx11::string::reserve((ulong)shapes);
    pSVar30 = shapes[0];
    *(undefined1 *)&shapes[0]->_vptr_Shape = 0x2d;
    puVar28 = (undefined1 *)((long)&pSVar30->_vptr_Shape + (long)__src);
LAB_004016f2:
    piVar14 = (int *)(ulong)(uVar7 + 0x30);
  }
  else {
    uVar34 = (ulong)uVar7;
    iVar31 = 1;
    do {
      uVar20 = (uint)uVar34;
      if (uVar20 < 100) {
        iVar31 = iVar31 + 1;
        break;
      }
      if (uVar20 < 1000) {
        iVar31 = iVar31 + 2;
        break;
      }
      if (uVar20 < 10000) {
        iVar31 = iVar31 + 3;
        break;
      }
      iVar31 = iVar31 + 4;
      uVar34 = uVar34 / 10000;
    } while (99999 < uVar20);
    pSVar10 = (Shape *)(ulong)(uint)(iVar31 + -(argc >> 0x1f));
    shapes[1] = (Shape *)0x0;
    shapes[0] = (Shape *)(shapes + 2);
    shapes[2] = (Shape *)((ulong)shapes[2]._1_7_ << 8);
    std::__cxx11::string::reserve((ulong)shapes);
    pSVar30 = shapes[0];
                    /* Unresolved local var: uint __pos@[???] */
    builtin_strncpy(__digits,"0001020304050607",0x10);
    *(undefined1 *)&shapes[0]->_vptr_Shape = 0x2d;
    puVar28 = (undefined1 *)((long)&pSVar30->_vptr_Shape + (long)__src);
    builtin_strncpy(__digits + 0x10,
                    "0809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
                    ,0xb9);
    if (99 < uVar7) {
      uVar20 = iVar31 - 1;
      do {
                    /* Unresolved local var: uint __num@[???] */
        uVar26 = uVar7;
        uVar7 = uVar26 / 100;
        uVar23 = (uVar26 % 100) * 2;
        cVar1 = __digits[uVar23];
        puVar28[uVar20] = __digits[uVar23 + 1];
        uVar23 = uVar20 - 1;
        uVar20 = uVar20 - 2;
        puVar28[uVar23] = cVar1;
      } while (9999 < uVar26);
      if (uVar26 < 1000) goto LAB_004016f2;
    }
                    /* Unresolved local var: uint __num@[???] */
    piVar14 = (int *)(ulong)(byte)__digits[uVar7 * 2];
    puVar28[1] = __digits[uVar7 * 2 + 1];
  }
  ppSVar27 = shapes;
  *puVar28 = (char)piVar14;
  *(undefined1 *)((long)&pSVar10->_vptr_Shape + (long)&shapes[0]->_vptr_Shape) = 0;
                    /* Unresolved local var: size_type __sz@[DW_OP_reg1(RDX)] */
  shapes[1] = pSVar10;
  if ((Shape *)(0x7ffffffffffffffe - d._M_string_length) < pSVar10) {
    if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040136c to 00401370 has its CatchHandler @ 00401418 */
    std::__throw_length_error("basic_string::append");
LAB_00401371:
    if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040138b to 0040138f has its CatchHandler @ 00401390 */
    uVar9 = std::__throw_length_error("vector::_M_realloc_append");
                    /* catch() { ... } // from try @ 0040138b with catch @ 00401390 */
    local_168 = local_1e0;
    local_178 = __src;
    local_170 = piVar14;
    std::_Vector_base<int,_std::allocator<int>_>::~_Vector_base
              ((_Vector_base<int,_std::allocator<int>_> *)&local_178);
LAB_004013b8:
    std::__cxx11::string::_M_dispose();
    geo::Shape::live_count = geo::Shape::live_count + -2;
    if (lVar2 == *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      _Unwind_Resume(uVar9);
    }
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
                    /* try { // try from 00401747 to 0040174b has its CatchHandler @ 00401fcb */
  std::__cxx11::string::_M_append((char *)&d,(ulong)shapes[0]);
  std::__cxx11::string::_M_dispose();
                    /* Unresolved local var: int total@[???] */
                    /* try { // try from 00401759 to 004019a9 has its CatchHandler @ 00401fb0 */
  pSVar10 = operator_new(0x18);
  iVar31 = geo::Shape::live_count;
  pSVar10->id_ = 10;
  *(undefined4 *)&pSVar10[1]._vptr_Shape = 3;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  pSVar10->_vptr_Shape = (_func_int_varargs **)&PTR__Rect_00404c30;
  *(uint *)&pSVar10->field_0xc = argc + 2U;
  shapes[0] = pSVar10;
  pSVar11 = operator_new(0x18);
  geo::Shape::live_count = iVar31 + 2;
  pSVar11->_vptr_Shape = (_func_int_varargs **)&PTR__Square_00404c68;
  *(ulong *)&pSVar11->id_ = CONCAT44(iVar5,0xb);
  pSVar11[1]._vptr_Shape = (_func_int_varargs **)CONCAT44(iVar5,iVar5);
  shapes[1] = pSVar11;
  shapes[2] = operator_new(0x10);
  pSVar30 = shapes[0];
  geo::Shape::live_count = iVar31 + 3;
                    /* Unresolved local var: int i@[???] */
  shapes[2]->_vptr_Shape = (_func_int_varargs **)&PTR__Circle_00404ca0;
  local_1d4 = 0;
  *(ulong *)&shapes[2]->id_ = CONCAT44(argc,0xc);
  iVar31 = geo::Rect::area((Rect *)shapes[0]);
  ppSVar32 = ppSVar27;
  while( true ) {
    iVar6 = (*pSVar30->_vptr_Shape[3])(pSVar30);
                    /* Unresolved local var: Square * sq@[???] */
    lVar12 = __dynamic_cast(pSVar30,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
    if (lVar12 == 0) {
      lVar12 = __dynamic_cast(pSVar30,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
      uVar7 = 200;
      if (lVar12 == 0) {
        lVar12 = __dynamic_cast(pSVar30,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
        uVar7 = -(uint)(lVar12 != 0) & 300;
      }
    }
    else {
      uVar7 = *(int *)(lVar12 + 0x14) + 100;
    }
    local_1d4 = local_1d4 + iVar31 + iVar6 + uVar7;
    if (ppSVar32 + 1 == &local_120) break;
    ppSVar32 = ppSVar32 + 1;
    pSVar30 = *ppSVar32;
    iVar31 = (*(*ppSVar32)->_vptr_Shape[2])(pSVar30);
  }
  sVar13 = strlen(*(char **)(pSVar11->_vptr_Shape[-1] + 8) +
                  (**(char **)(pSVar11->_vptr_Shape[-1] + 8) == '*'));
  *(ulong *)&pSVar10->field_0xc =
       CONCAT44((int)((ulong)*(undefined8 *)&pSVar10->field_0xc >> 0x20) + argc,
                (int)*(undefined8 *)&pSVar10->field_0xc + argc);
  iVar6 = (*pSVar10->_vptr_Shape[2])(pSVar10);
  iVar31 = geo::Shape::live_count;
  do {
                    /* Unresolved local var: int i@[???] */
    if (*ppSVar27 != (Shape *)0x0) {
      (*(*ppSVar27)->_vptr_Shape[1])();
    }
    iVar4 = geo::Shape::live_count;
    ppSVar27 = ppSVar27 + 1;
  } while (ppSVar27 != &local_120);
  piVar14 = operator_new__(0x20);
                    /* try { // try from 004019b2 to 004019b6 has its CatchHandler @ 00401fd4 */
  plVar15 = operator_new__(0x20);
                    /* Unresolved local var: int i@[???] */
  if (argc < -4) {
    local_1d0 = 0;
  }
  else {
    iVar21 = argc * 3 + 0xf;
    iVar24 = 0;
    lVar12 = 0;
    while ((int)lVar12 != 8) {
      piVar14[lVar12] = iVar24;
      iVar24 = iVar24 + 3;
      local_1d0 = (int)lVar12 + 1;
      if (iVar24 == iVar21) goto LAB_004019fd;
      lVar12 = (long)local_1d0;
    }
    do {
      if (iVar21 == iVar24 + 3) break;
      iVar24 = iVar24 + 6;
    } while (iVar21 != iVar24);
    local_1d0 = 8;
  }
LAB_004019fd:
                    /* Unresolved local var: int i@[???] */
  lVar12 = 0;
  for (iVar21 = 0; iVar21 != 4; iVar21 = iVar21 + 1) {
    plVar15[iVar21] = lVar12;
    lVar12 = lVar12 + 0x200000000;
  }
  do {
    if (lVar12 == 0xa00000000) break;
    lVar12 = lVar12 + 0x400000000;
  } while (lVar12 != 0xc00000000);
  if (local_1d0 != 0) {
    iVar21 = local_1d0 + -1;
    iVar24 = piVar14[iVar21];
    if (iVar21 == 0) {
      iVar29 = 0;
      iVar21 = 0;
    }
    else {
                    /* Unresolved local var: int s@[???]
                       Unresolved local var: int i@[???] */
      iVar24 = iVar24 + piVar14[(long)iVar21 + -1];
      iVar29 = local_1d0 + -2;
      if (iVar29 == 0) {
        iVar21 = 0;
      }
      else {
        iVar21 = 0;
        piVar16 = piVar14;
        do {
          iVar21 = iVar21 + *piVar16;
          piVar16 = piVar16 + 1;
        } while (piVar16 != piVar14 + (ulong)(local_1d0 - 3) + 1);
      }
    }
    local_1d0 = iVar21 + iVar24 + iVar29;
  }
                    /* Unresolved local var: longlong s@[???]
                       Unresolved local var: int i@[???] */
  lVar12 = 0;
  plVar17 = plVar15;
  do {
    lVar12 = lVar12 + *plVar17;
    plVar17 = plVar17 + 1;
  } while (plVar17 != plVar15 + 4);
  operator_delete__(plVar15);
                    /* Unresolved local var: int bias@[???]
                       Unresolved local var: int viaLambda@[???]
                       Unresolved local var: int acc@[???] */
  iVar29 = 0;
  operator_delete__(piVar14);
                    /* Unresolved local var: Vec2 a@[???]
                       Unresolved local var: Vec2 b@[???]
                       Unresolved local var: Vec2 c@[???]
                       Unresolved local var: int r@[???] */
  iVar21 = argc + 3;
                    /* Unresolved local var: int i@[???] */
  iVar24 = 0;
  if (0 < iVar21) {
    do {
                    /* Unresolved local var: int bias@[???] */
      iVar25 = iVar24 * iVar24;
      iVar24 = iVar24 + 1;
      iVar29 = iVar29 + iVar25 + argc * 2;
    } while (iVar21 != iVar24);
  }
                    /* Unresolved local var: int i@[???] */
  iVar25 = 0;
  iVar24 = argc;
  do {
                    /* try { // try from 00401b22 to 00401b26 has its CatchHandler @ 00401fc2 */
    iVar8 = guarded(iVar24);
    iVar24 = iVar24 + 1;
    iVar25 = iVar25 + iVar8;
  } while (iVar24 <= argc + 5);
                    /* try { // try from 00401b3d to 00401b41 has its CatchHandler @ 00401fe5 */
  iVar24 = guarded(argc * 200 + 0x68);
  local_1a4 = iVar24 + iVar25;
  while (0x1ffffffffffffffe < (ulong)(long)iVar21) {
    if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040145f to 00401463 has its CatchHandler @ 00401433 */
    auVar35 = __cxa_throw_bad_array_new_length();
    uVar9 = auVar35._0_8_;
    if (auVar35._8_8_ != 1) goto LAB_004013b8;
    piVar14 = (int *)__cxa_begin_catch(uVar9);
    iVar25 = iVar25 + *piVar14;
    __cxa_end_catch();
    local_1a4 = iVar25;
  }
                    /* try { // try from 00401b63 to 00401bbf has its CatchHandler @ 00401fb0 */
  piVar14 = operator_new__((long)iVar21 << 2);
                    /* Unresolved local var: int i@[???] */
  iVar24 = 0;
  lVar18 = 0;
  if (iVar21 != 0) {
    do {
      piVar14[lVar18] = (int)lVar18 * (int)lVar18;
      lVar18 = lVar18 + 1;
    } while (lVar18 != (ulong)(argc + 2U) + 1);
    iVar24 = 0;
    piVar16 = piVar14;
    do {
                    /* Unresolved local var: int i@[???] */
      iVar24 = iVar24 + *piVar16;
      piVar16 = piVar16 + 1;
    } while (piVar14 + lVar18 != piVar16);
  }
  operator_delete__(piVar14);
                    /* Unresolved local var: Widget * w@[???]
                       Unresolved local var: Named * n@[???]
                       Unresolved local var: Counted * c@[???]
                       Unresolved local var: int r@[???] */
  this = operator_new(0x28);
  piVar14 = (int *)0x0;
  (this->super_Counted)._vptr_Counted = (_func_int_varargs **)&PTR__Widget_00404d08;
  (this->super_Named)._vptr_Named = (_func_int_varargs **)&PTR__Widget_00404cd8;
  (this->super_Named).name_ = "gadget";
  this->tag_ = argc * 7;
  *(ulong *)&(this->super_Counted).count_ = (ulong)(uint)argc << 0x20;
  iVar25 = Widget::bump((Widget *)&this->super_Counted,2);
  iVar8 = Widget::bump((Widget *)&this->super_Counted,3);
  __s = Widget::name(this);
  sVar19 = strlen(__s);
  Widget::~Widget((Widget *)&this->super_Counted);
                    /* Unresolved local var: int i@[???] */
  iVar22 = 0;
  local_1e0 = (int *)0x0;
  __src = (void *)0x0;
  do {
    while (iVar3 = iVar22 * 5, local_1e0 != piVar14) {
      iVar22 = iVar22 + 1;
      *piVar14 = iVar3;
      piVar14 = piVar14 + 1;
      __dest = __src;
      if (iVar21 < iVar22) goto LAB_00401da0;
    }
                    /* Unresolved local var: ptrdiff_t __dif@[???] */
    __n = (long)local_1e0 - (long)__src;
    lVar18 = (long)__n >> 2;
    if (lVar18 == 0x1fffffffffffffff) goto LAB_00401371;
    lVar33 = 1;
    if (lVar18 != 0) {
      lVar33 = lVar18;
    }
    uVar34 = lVar33 + lVar18;
    if (0x1fffffffffffffff < uVar34) {
      uVar34 = 0x1fffffffffffffff;
    }
                    /* try { // try from 00401cf7 to 00401cfb has its CatchHandler @ 00401fb9 */
    __dest = operator_new(uVar34 * 4);
                    /* Unresolved local var: _Guard_alloc __guard@[???] */
                    /* Unresolved local var: ptrdiff_t __count@[???] */
    *(int *)((long)__dest + __n) = iVar3;
    if (__n != 0) {
      __dest = memcpy(__dest,__src,__n);
    }
    piVar14 = (int *)((long)__dest + __n + 4);
    if (__src != (void *)0x0) {
      operator_delete(__src,(long)local_1e0 - (long)__src);
    }
    local_1e0 = (int *)((long)__dest + uVar34 * 4);
    iVar22 = iVar22 + 1;
    __src = __dest;
  } while (iVar22 <= iVar21);
LAB_00401da0:
  local_198 = (int)sVar13;
  lVar18 = (long)argc * 100;
  if (0xfa < lVar18) {
    lVar18 = 0xfa;
  }
  if (lVar18 < 0x32) {
    lVar18 = 0x32;
  }
  iVar22 = 0x3c;
  if (iVar29 < 0x3d) {
    iVar22 = iVar29;
  }
  if (iVar22 < 5) {
    iVar22 = 5;
  }
                    /* Unresolved local var: size_t i@[???] */
  local_180 = (int)sVar19;
                    /* Unresolved local var: ptrdiff_t __dif@[???] */
  if ((long)piVar14 - (long)__dest == 0) {
    iVar29 = 0;
  }
  else {
    uVar34 = 0;
    iVar29 = 0;
    do {
      iVar29 = iVar29 + *(int *)((long)__dest + uVar34 * 4);
      uVar34 = uVar34 + 1;
    } while (uVar34 < (ulong)((long)piVar14 - (long)__dest >> 2));
  }
  local_168 = local_1e0;
  local_178 = __dest;
  local_170 = piVar14;
  std::_Vector_base<int,_std::allocator<int>_>::~_Vector_base
            ((_Vector_base<int,_std::allocator<int>_> *)&local_178);
  uVar7 = iVar5 * iVar5 * 3 + iVar5 * argc +
          iVar6 + iVar31 + local_1d4 + local_198 + iVar4 +
          local_1d0 + 0x3fc + (int)((ulong)lVar12 >> 0x20) + iVar21 * 10 + iVar22 + (int)lVar18 +
          local_1a4 + iVar24 + iVar25 + iVar8 + local_180 + argc * 0x14 + iVar29 +
          (int)d._M_string_length;
                    /* try { // try from 00401ec1 to 00401ec5 has its CatchHandler @ 00401fb0 */
  __printf_chk(2,"%s total=%d live=%d\n",d._M_dataplus._M_p,uVar7,geo::Shape::live_count);
  std::__cxx11::string::_M_dispose();
  geo::Shape::live_count = geo::Shape::live_count + -2;
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7 & 0x7f;
}



uint main(uint param_1)

{
  int iVar1;
  Rect RVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined8 uVar8;
  Rect *pRVar9;
  long *plVar10;
  long lVar11;
  size_t sVar12;
  int *piVar13;
  int *piVar14;
  long *plVar15;
  long lVar16;
  Widget *this;
  char *pcVar17;
  size_t sVar18;
  void *__dest;
  uint uVar19;
  int iVar20;
  int iVar21;
  uint uVar22;
  int iVar23;
  int iVar24;
  uint uVar25;
  Rect **ppRVar26;
  Rect *pRVar27;
  int iVar28;
  size_t __n;
  void *__src;
  int iVar29;
  Rect **ppRVar30;
  long lVar31;
  ulong uVar32;
  long in_FS_OFFSET;
  undefined1 auVar33 [16];
  int *local_1e0;
  int local_1d4;
  int local_1d0;
  int local_1a4;
  int local_198;
  int local_180;
  void *local_178;
  int *local_170;
  int *local_168;
  undefined2 *local_158;
  long local_150;
  undefined2 local_148;
  undefined1 local_146;
  Rect *local_138;
  Rect *local_130;
  undefined8 *local_128;
  Rect *local_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined1 uStack_60;
  undefined7 uStack_5f;
  undefined1 uStack_58;
  char acStack_57 [23];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = param_1 + 1;
  geo::Shape::live_count = geo::Shape::live_count + 2;
  uVar6 = -param_1;
  if ((int)-param_1 < 0) {
    uVar6 = param_1;
  }
  local_148 = 0x3d6e;
  local_150 = 2;
  __src = (void *)(ulong)(param_1 >> 0x1f);
  local_146 = 0;
  local_158 = &local_148;
  if (uVar6 < 10) {
    local_138 = (Rect *)&local_128;
    plVar10 = (long *)(ulong)(-((int)param_1 >> 0x1f) + 1);
    local_128 = (undefined8 *)((ulong)local_128._1_7_ << 8);
    local_130 = (Rect *)0x0;
    std::__cxx11::string::reserve((ulong)&local_138);
    pRVar27 = local_138;
    *local_138 = (Rect)0x2d;
    pRVar27 = pRVar27 + (long)__src;
LAB_004016f2:
    piVar13 = (int *)(ulong)(uVar6 + 0x30);
  }
  else {
    uVar32 = (ulong)uVar6;
    iVar29 = 1;
    do {
      uVar19 = (uint)uVar32;
      if (uVar19 < 100) {
        iVar29 = iVar29 + 1;
        break;
      }
      if (uVar19 < 1000) {
        iVar29 = iVar29 + 2;
        break;
      }
      if (uVar19 < 10000) {
        iVar29 = iVar29 + 3;
        break;
      }
      iVar29 = iVar29 + 4;
      uVar32 = uVar32 / 10000;
    } while (99999 < uVar19);
    plVar10 = (long *)(ulong)(uint)(iVar29 + -((int)param_1 >> 0x1f));
    local_130 = (Rect *)0x0;
    local_138 = (Rect *)&local_128;
    local_128 = (undefined8 *)((ulong)local_128._1_7_ << 8);
    std::__cxx11::string::reserve((ulong)&local_138);
    pRVar27 = local_138;
    local_118 = 0x3330323031303030;
    uStack_110 = 0x3730363035303430;
    *local_138 = (Rect)0x2d;
    pRVar27 = pRVar27 + (long)__src;
    local_108 = 0x3131303139303830;
    uStack_100 = 0x3531343133313231;
    local_f8 = 0x3931383137313631;
    uStack_f0 = 0x3332323231323032;
    local_e8 = 0x3732363235323432;
    uStack_e0 = 0x3133303339323832;
    local_d8 = 0x3533343333333233;
    uStack_d0 = 0x3933383337333633;
    local_c8 = 0x3334323431343034;
    uStack_c0 = 0x3734363435343434;
    local_b8 = 0x3135303539343834;
    uStack_b0 = 0x3535343533353235;
    local_a8 = 0x3935383537353635;
    uStack_a0 = 0x3336323631363036;
    local_98 = 0x3736363635363436;
    uStack_90 = 0x3137303739363836;
    local_88 = 0x3537343733373237;
    uStack_80 = 0x3937383737373637;
    local_78 = 0x3338323831383038;
    uStack_70 = 0x3738363835383438;
    local_68 = 0x3139303939383838;
    uStack_60 = 0x39;
    uStack_5f = 0x35393439333932;
    uStack_58 = 0x39;
    builtin_strncpy(acStack_57,"6979899",8);
    if (99 < uVar6) {
      uVar19 = iVar29 - 1;
      do {
        uVar25 = uVar6;
        uVar6 = uVar25 / 100;
        uVar22 = (uVar25 % 100) * 2;
        RVar2 = *(Rect *)((long)&local_118 + (ulong)uVar22);
        pRVar27[uVar19] = *(Rect *)((long)&local_118 + (ulong)(uVar22 + 1));
        uVar22 = uVar19 - 1;
        uVar19 = uVar19 - 2;
        pRVar27[uVar22] = RVar2;
      } while (9999 < uVar25);
      if (uVar25 < 1000) goto LAB_004016f2;
    }
    piVar13 = (int *)(ulong)*(byte *)((long)&local_118 + (ulong)(uVar6 * 2));
    pRVar27[1] = *(Rect *)((long)&local_118 + (ulong)(uVar6 * 2 + 1));
  }
  ppRVar26 = &local_138;
  *pRVar27 = SUB81(piVar13,0);
  local_138[(long)plVar10] = (Rect)0x0;
  local_130 = (Rect *)plVar10;
  if ((long *)(0x7ffffffffffffffe - local_150) < plVar10) {
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040136c to 00401370 has its CatchHandler @ 00401418 */
    std::__throw_length_error("basic_string::append");
LAB_00401371:
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040138b to 0040138f has its CatchHandler @ 00401390 */
    uVar8 = std::__throw_length_error("vector::_M_realloc_append");
                    /* catch() { ... } // from try @ 0040138b with catch @ 00401390 */
    local_168 = local_1e0;
    local_178 = __src;
    local_170 = piVar13;
    std::_Vector_base<int,std::allocator<int>>::~_Vector_base
              ((_Vector_base<int,std::allocator<int>> *)&local_178);
LAB_004013b8:
    std::__cxx11::string::_M_dispose();
    geo::Shape::live_count = geo::Shape::live_count + -2;
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      _Unwind_Resume(uVar8);
    }
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
                    /* try { // try from 00401747 to 0040174b has its CatchHandler @ 00401fcb */
  std::__cxx11::string::_M_append((char *)&local_158,(ulong)local_138);
  std::__cxx11::string::_M_dispose();
                    /* try { // try from 00401759 to 004019a9 has its CatchHandler @ 00401fb0 */
  pRVar9 = operator_new(0x18);
  iVar29 = geo::Shape::live_count;
  *(undefined4 *)(pRVar9 + 8) = 10;
  *(undefined4 *)(pRVar9 + 0x10) = 3;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *(undefined ***)pRVar9 = &PTR__Rect_00404c30;
  *(uint *)(pRVar9 + 0xc) = param_1 + 2;
  local_138 = pRVar9;
  plVar10 = operator_new(0x18);
  geo::Shape::live_count = iVar29 + 2;
  *plVar10 = (long)&PTR__Square_00404c68;
  plVar10[1] = CONCAT44(iVar1,0xb);
  plVar10[2] = CONCAT44(iVar1,iVar1);
  local_130 = (Rect *)plVar10;
  local_128 = operator_new(0x10);
  pRVar27 = local_138;
  geo::Shape::live_count = iVar29 + 3;
  *local_128 = &PTR__Circle_00404ca0;
  local_1d4 = 0;
  local_128[1] = CONCAT44(param_1,0xc);
  iVar29 = geo::Rect::area(local_138);
  ppRVar30 = ppRVar26;
  while( true ) {
    iVar5 = (**(code **)(*(long *)pRVar27 + 0x18))(pRVar27);
    lVar11 = __dynamic_cast(pRVar27,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
    if (lVar11 == 0) {
      lVar11 = __dynamic_cast(pRVar27,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
      uVar6 = 200;
      if (lVar11 == 0) {
        lVar11 = __dynamic_cast(pRVar27,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
        uVar6 = -(uint)(lVar11 != 0) & 300;
      }
    }
    else {
      uVar6 = *(int *)(lVar11 + 0x14) + 100;
    }
    local_1d4 = local_1d4 + iVar29 + iVar5 + uVar6;
    if (ppRVar30 + 1 == &local_120) break;
    ppRVar30 = ppRVar30 + 1;
    pRVar27 = *ppRVar30;
    iVar29 = (**(code **)(*(long *)*ppRVar30 + 0x10))(pRVar27);
  }
  pcVar17 = *(char **)(*(long *)(*plVar10 + -8) + 8);
  sVar12 = strlen(pcVar17 + (*pcVar17 == '*'));
  *(ulong *)(pRVar9 + 0xc) =
       CONCAT44((int)((ulong)*(undefined8 *)(pRVar9 + 0xc) >> 0x20) + param_1,
                (int)*(undefined8 *)(pRVar9 + 0xc) + param_1);
  iVar5 = (**(code **)(*(long *)pRVar9 + 0x10))(pRVar9);
  iVar29 = geo::Shape::live_count;
  do {
    if (*ppRVar26 != (Rect *)0x0) {
      (**(code **)(*(long *)*ppRVar26 + 8))();
    }
    iVar4 = geo::Shape::live_count;
    ppRVar26 = ppRVar26 + 1;
  } while (ppRVar26 != &local_120);
  piVar13 = operator_new__(0x20);
                    /* try { // try from 004019b2 to 004019b6 has its CatchHandler @ 00401fd4 */
  plVar10 = operator_new__(0x20);
  if ((int)param_1 < -4) {
    local_1d0 = 0;
  }
  else {
    iVar20 = param_1 * 3 + 0xf;
    iVar23 = 0;
    lVar11 = 0;
    while ((int)lVar11 != 8) {
      piVar13[lVar11] = iVar23;
      iVar23 = iVar23 + 3;
      local_1d0 = (int)lVar11 + 1;
      if (iVar23 == iVar20) goto LAB_004019fd;
      lVar11 = (long)local_1d0;
    }
    do {
      if (iVar20 == iVar23 + 3) break;
      iVar23 = iVar23 + 6;
    } while (iVar20 != iVar23);
    local_1d0 = 8;
  }
LAB_004019fd:
  lVar11 = 0;
  for (iVar20 = 0; iVar20 != 4; iVar20 = iVar20 + 1) {
    plVar10[iVar20] = lVar11;
    lVar11 = lVar11 + 0x200000000;
  }
  do {
    if (lVar11 == 0xa00000000) break;
    lVar11 = lVar11 + 0x400000000;
  } while (lVar11 != 0xc00000000);
  if (local_1d0 != 0) {
    iVar20 = local_1d0 + -1;
    iVar23 = piVar13[iVar20];
    if (iVar20 == 0) {
      iVar28 = 0;
      iVar20 = 0;
    }
    else {
      iVar23 = iVar23 + piVar13[(long)iVar20 + -1];
      iVar28 = local_1d0 + -2;
      if (iVar28 == 0) {
        iVar20 = 0;
      }
      else {
        iVar20 = 0;
        piVar14 = piVar13;
        do {
          iVar20 = iVar20 + *piVar14;
          piVar14 = piVar14 + 1;
        } while (piVar14 != piVar13 + (ulong)(local_1d0 - 3) + 1);
      }
    }
    local_1d0 = iVar20 + iVar23 + iVar28;
  }
  lVar11 = 0;
  plVar15 = plVar10;
  do {
    lVar11 = lVar11 + *plVar15;
    plVar15 = plVar15 + 1;
  } while (plVar15 != plVar10 + 4);
  operator_delete__(plVar10);
  iVar28 = 0;
  operator_delete__(piVar13);
  iVar20 = param_1 + 3;
  iVar23 = 0;
  if (0 < iVar20) {
    do {
      iVar24 = iVar23 * iVar23;
      iVar23 = iVar23 + 1;
      iVar28 = iVar28 + iVar24 + param_1 * 2;
    } while (iVar20 != iVar23);
  }
  iVar23 = 0;
  uVar6 = param_1;
  do {
                    /* try { // try from 00401b22 to 00401b26 has its CatchHandler @ 00401fc2 */
    iVar24 = guarded(uVar6);
    uVar6 = uVar6 + 1;
    iVar23 = iVar23 + iVar24;
  } while ((int)uVar6 <= (int)(param_1 + 5));
                    /* try { // try from 00401b3d to 00401b41 has its CatchHandler @ 00401fe5 */
  iVar24 = guarded(param_1 * 200 + 0x68);
  local_1a4 = iVar24 + iVar23;
  while (0x1ffffffffffffffe < (ulong)(long)iVar20) {
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
                    /* try { // try from 0040145f to 00401463 has its CatchHandler @ 00401433 */
    auVar33 = __cxa_throw_bad_array_new_length();
    uVar8 = auVar33._0_8_;
    if (auVar33._8_8_ != 1) goto LAB_004013b8;
    piVar13 = (int *)__cxa_begin_catch(uVar8);
    iVar23 = iVar23 + *piVar13;
    __cxa_end_catch();
    local_1a4 = iVar23;
  }
                    /* try { // try from 00401b63 to 00401bbf has its CatchHandler @ 00401fb0 */
  piVar13 = operator_new__((long)iVar20 << 2);
  iVar23 = 0;
  lVar16 = 0;
  if (iVar20 != 0) {
    do {
      piVar13[lVar16] = (int)lVar16 * (int)lVar16;
      lVar16 = lVar16 + 1;
    } while (lVar16 != (ulong)(param_1 + 2) + 1);
    iVar23 = 0;
    piVar14 = piVar13;
    do {
      iVar23 = iVar23 + *piVar14;
      piVar14 = piVar14 + 1;
    } while (piVar13 + lVar16 != piVar14);
  }
  operator_delete__(piVar13);
  this = operator_new(0x28);
  piVar13 = (int *)0x0;
  *(undefined ***)(this + 0x10) = &PTR__Widget_00404d08;
  *(undefined ***)this = &PTR__Widget_00404cd8;
  *(char **)(this + 8) = "gadget";
  *(uint *)(this + 0x20) = param_1 * 7;
  *(ulong *)(this + 0x18) = (ulong)param_1 << 0x20;
  iVar24 = Widget::bump(this + 0x10,2);
  iVar7 = Widget::bump(this + 0x10,3);
  pcVar17 = (char *)Widget::name(this);
  sVar18 = strlen(pcVar17);
  Widget::~Widget(this + 0x10);
  iVar21 = 0;
  local_1e0 = (int *)0x0;
  __src = (void *)0x0;
  do {
    while (iVar3 = iVar21 * 5, local_1e0 != piVar13) {
      iVar21 = iVar21 + 1;
      *piVar13 = iVar3;
      piVar13 = piVar13 + 1;
      __dest = __src;
      if (iVar20 < iVar21) goto LAB_00401da0;
    }
    __n = (long)local_1e0 - (long)__src;
    lVar16 = (long)__n >> 2;
    if (lVar16 == 0x1fffffffffffffff) goto LAB_00401371;
    lVar31 = 1;
    if (lVar16 != 0) {
      lVar31 = lVar16;
    }
    uVar32 = lVar31 + lVar16;
    if (0x1fffffffffffffff < uVar32) {
      uVar32 = 0x1fffffffffffffff;
    }
                    /* try { // try from 00401cf7 to 00401cfb has its CatchHandler @ 00401fb9 */
    __dest = operator_new(uVar32 * 4);
    *(int *)((long)__dest + __n) = iVar3;
    if (__n != 0) {
      __dest = memcpy(__dest,__src,__n);
    }
    piVar13 = (int *)((long)__dest + __n + 4);
    if (__src != (void *)0x0) {
      operator_delete(__src,(long)local_1e0 - (long)__src);
    }
    local_1e0 = (int *)((long)__dest + uVar32 * 4);
    iVar21 = iVar21 + 1;
    __src = __dest;
  } while (iVar21 <= iVar20);
LAB_00401da0:
  local_198 = (int)sVar12;
  lVar16 = (long)(int)param_1 * 100;
  if (0xfa < lVar16) {
    lVar16 = 0xfa;
  }
  if (lVar16 < 0x32) {
    lVar16 = 0x32;
  }
  iVar21 = 0x3c;
  if (iVar28 < 0x3d) {
    iVar21 = iVar28;
  }
  if (iVar21 < 5) {
    iVar21 = 5;
  }
  local_180 = (int)sVar18;
  if ((long)piVar13 - (long)__dest == 0) {
    iVar28 = 0;
  }
  else {
    uVar32 = 0;
    iVar28 = 0;
    do {
      iVar28 = iVar28 + *(int *)((long)__dest + uVar32 * 4);
      uVar32 = uVar32 + 1;
    } while (uVar32 < (ulong)((long)piVar13 - (long)__dest >> 2));
  }
  local_168 = local_1e0;
  local_178 = __dest;
  local_170 = piVar13;
  std::_Vector_base<int,std::allocator<int>>::~_Vector_base
            ((_Vector_base<int,std::allocator<int>> *)&local_178);
  uVar6 = iVar1 * iVar1 * 3 + iVar1 * param_1 +
          iVar5 + iVar29 + local_1d4 + local_198 + iVar4 +
          local_1d0 + 0x3fc + (int)((ulong)lVar11 >> 0x20) + iVar20 * 10 + iVar21 + (int)lVar16 +
          local_1a4 + iVar23 + iVar24 + iVar7 + local_180 + param_1 * 0x14 + iVar28 + (int)local_150
  ;
                    /* try { // try from 00401ec1 to 00401ec5 has its CatchHandler @ 00401fb0 */
  __printf_chk(2,"%s total=%d live=%d\n",local_158,uVar6,geo::Shape::live_count);
  std::__cxx11::string::_M_dispose();
  geo::Shape::live_count = geo::Shape::live_count + -2;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6 & 0x7f;
}


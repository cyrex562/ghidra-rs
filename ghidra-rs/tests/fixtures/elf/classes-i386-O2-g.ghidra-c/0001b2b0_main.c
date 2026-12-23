
/* WARNING: Unknown calling convention */

intptr_t main(intptr_t argc,char **argv)

{
  undefined *puVar1;
  undefined *puVar2;
  undefined *puVar3;
  undefined *puVar4;
  undefined *puVar5;
  undefined *puVar6;
  undefined *puVar7;
  undefined *puVar8;
  undefined4 uVar9;
  undefined4 *static_ptr;
  int *piVar10;
  void *pvVar11;
  intptr_t iVar12;
  vector<int,_std::__1::allocator<int>_> *__s;
  uint uVar13;
  size_t size;
  uint uVar14;
  int iVar15;
  undefined8 *puVar16;
  pointer piVar17;
  uint uVar18;
  uint uVar19;
  __class_type_info *p_Var20;
  int iVar21;
  int iVar22;
  intptr_t iVar23;
  int iVar25;
  int iVar26;
  undefined1 auVar24 [16];
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  undefined1 auVar32 [16];
  intptr_t in_stack_ffffff64;
  int local_90;
  int *local_8c;
  int local_88;
  int local_84;
  int local_80;
  intptr_t local_7c;
  int local_78;
  uint local_74;
  int local_70;
  pointer local_6c;
  uint local_68;
  vector<int,_std::__1::allocator<int>_> v;
  string d;
  undefined1 local_44 [4];
  int *local_40;
  vector<int,_std::__1::allocator<int>_> *local_3c;
  __class_type_info *local_38;
  byte local_31;
  int local_30;
  uint local_2c;
  undefined4 *local_28;
  int *local_24;
  int *local_20;
  __class_type_info *local_1c;
  intptr_t local_18;
  undefined **local_14;
  
                    /* Unresolved local var: Pair p@[???]
                       Unresolved local var: intptr_t total@[???]
                       Unresolved local var: intptr_t x@[???]
                       Unresolved local var: intptr_t y@[???] */
  local_8c = &geo::Shape::live_count;
  geo::Shape::live_count = geo::Shape::live_count + 2;
  INSERT(0,0x1eb702,1,0x1f);
                    /* Unresolved local var: string s@[???] */
                    /* Unresolved local var: size_t __count@[???] */
  INSERT(d.field_0.__rep_.__l.field_0,0,0,1);
                    /* try { // try from 0001b2e5 to 0001b2f9 has its CatchHandler @ 0001bbe5 */
  local_14 = &__DT_PLTGOT;
  std::__1::to_string(argc);
  if (((byte)local_44[0] & 1) == 0) {
    piVar10 = (int *)((uint)local_44 >> 1 & 0x7f);
    __s = (vector<int,_std::__1::allocator<int>_> *)(local_44 + 1);
  }
  else {
    piVar10 = local_40;
    __s = local_3c;
  }
                    /* try { // try from 0001b30f to 0001b31f has its CatchHandler @ 0001bbc2 */
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::append
            (&d,(value_type *)__s,(size_type)piVar10);
  if (((byte)local_44[0] & 1) != 0) {
                    /* Unresolved local var: size_t __size@[???] */
    operator_delete(local_3c,(uint)local_44 & 0xfffffffe);
  }
                    /* Unresolved local var: Shape *[3] shapes@[???]
                       Unresolved local var: intptr_t total@[???]
                       try { // try from 0001b33b to 0001b3d7 has its CatchHandler @ 0001bbe7 */
  local_28 = operator_new(0x10);
  local_28[1] = 10;
  iVar23 = geo::Shape::live_count;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *local_28 = &PTR__Shape_0003c6e8;
  local_2c = argc + 2;
  local_28[2] = local_2c;
  local_28[3] = 3;
  piVar10 = operator_new(0x14);
  local_68 = argc + 1;
  piVar10[1] = 0xb;
  piVar10[2] = local_68;
  piVar10[3] = local_68;
  *piVar10 = (int)&PTR__Shape_0003c75c;
  local_30 = iVar23 + 2;
  geo::Shape::live_count = local_30;
  piVar10[4] = local_68;
  local_24 = operator_new(0xc);
  static_ptr = local_28;
  local_24[1] = 0xc;
  *local_24 = (int)&PTR__Shape_0003c734;
  iVar21 = iVar23 + 3;
  geo::Shape::live_count = iVar21;
  local_24[2] = argc;
                    /* Unresolved local var: intptr_t i@[???]
                       Unresolved local var: Square * sq@[???] */
  local_38 = (__class_type_info *)&geo::Square::typeinfo;
  local_1c = (__class_type_info *)&geo::Shape::typeinfo;
  local_20 = piVar10;
  pvVar11 = __dynamic_cast(local_28,(__class_type_info *)&geo::Shape::typeinfo,
                           (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar11 == (void *)0x0) {
    pvVar11 = __dynamic_cast(static_ptr,local_1c,(__class_type_info *)&geo::Rect::typeinfo,0);
    piVar10 = local_20;
    local_88 = 200;
    if (pvVar11 == (void *)0x0) {
      pvVar11 = __dynamic_cast(static_ptr,local_1c,(__class_type_info *)&geo::Circle::typeinfo,0);
      local_88 = 300;
      if (pvVar11 == (void *)0x0) {
        local_88 = 0;
      }
    }
  }
  else {
    local_88 = *(int *)((int)pvVar11 + 0x10) + 100;
    piVar10 = local_20;
  }
  pvVar11 = __dynamic_cast(piVar10,local_1c,local_38,0);
  p_Var20 = local_1c;
  if (pvVar11 == (void *)0x0) {
    pvVar11 = __dynamic_cast(piVar10,local_1c,(__class_type_info *)&geo::Rect::typeinfo,0);
    local_84 = 200;
    if (pvVar11 == (void *)0x0) {
      pvVar11 = __dynamic_cast(local_20,p_Var20,(__class_type_info *)&geo::Circle::typeinfo,0);
      local_84 = 300;
      if (pvVar11 == (void *)0x0) {
        local_84 = 0;
      }
    }
  }
  else {
    local_84 = *(int *)((int)pvVar11 + 0x10) + 100;
  }
  piVar10 = local_24;
  pvVar11 = __dynamic_cast(local_24,p_Var20,local_38,0);
  if (pvVar11 == (void *)0x0) {
    pvVar11 = __dynamic_cast(piVar10,p_Var20,(__class_type_info *)&geo::Rect::typeinfo,0);
    local_80 = 200;
    if (pvVar11 == (void *)0x0) {
      pvVar11 = __dynamic_cast(piVar10,p_Var20,(__class_type_info *)&geo::Circle::typeinfo,0);
      local_80 = 300;
      if (pvVar11 == (void *)0x0) {
        local_80 = 0;
      }
    }
  }
  else {
    local_80 = *(int *)((int)pvVar11 + 0x10) + 100;
  }
                    /* Unresolved local var: intptr_t i@[???] */
  geo::Shape::live_count = local_30;
  operator_delete(local_28,0x10);
  (**(code **)(*local_20 + 4))(local_20);
  (**(code **)(*piVar10 + 4))(piVar10);
  local_7c = geo::Shape::live_count;
                    /* Unresolved local var: Stack<int> si@[???]
                       Unresolved local var: intptr_t popped@[???]
                       Unresolved local var: Stack<long_long> sl@[???]
                       try { // try from 0001b57e to 0001b58a has its CatchHandler @ 0001bbe7 */
  pvVar11 = operator_new__(0x20);
  uVar14 = local_2c;
  local_20 = (int *)(argc + 3);
  local_28 = (undefined4 *)(argc * argc + local_2c);
  local_38 = (__class_type_info *)(argc + 5);
                    /* Unresolved local var: intptr_t i@[???] */
  if (-5 < argc) {
    iVar15 = argc + 4;
    if (iVar15 < 1) {
      iVar15 = 0;
    }
    iVar22 = 0;
    uVar13 = 0;
    do {
      if (uVar13 == 8) {
        local_1c = (__class_type_info *)0x8;
        if (iVar15 == 0) goto LAB_0001b618;
      }
      else {
        local_1c = (__class_type_info *)(uVar13 + 1);
        *(int *)((int)pvVar11 + uVar13 * 4) = iVar22;
        if (iVar15 == 0) {
          if ((int)uVar13 < 0) {
            local_30 = 0;
          }
          else {
            local_30 = *(int *)((int)pvVar11 + uVar13 * 4);
            local_1c = (__class_type_info *)0x0;
            if (uVar13 != 0) {
              local_30 = local_30 + *(int *)((int)pvVar11 + uVar13 * 4 + -4);
              uVar13 = uVar13 - 1;
              local_24 = (int *)0x0;
              if (uVar13 != 0) goto LAB_0001b62c;
              goto LAB_0001b6f4;
            }
          }
          local_24 = (int *)0x0;
          goto LAB_0001b6f4;
        }
      }
      iVar15 = iVar15 + -1;
      iVar22 = iVar22 + 3;
      uVar13 = (uint)local_1c;
    } while( true );
  }
  operator_delete__(pvVar11);
  local_2c = 5;
  local_24 = (int *)0x0;
  local_1c = (__class_type_info *)0x0;
  local_30 = 0;
LAB_0001b752:
  iVar15 = (uVar14 + argc) * (int)local_20;
  local_78 = (int)local_28 * 3;
  uVar14 = 0xfa;
  if ((uint)(argc * 100) < 0xfa) {
    uVar14 = argc * 100;
  }
  local_74 = 0x32;
  if (0 < argc) {
    local_74 = uVar14;
  }
                    /* Unresolved local var: intptr_t r@[???]
                       Unresolved local var: Failure * f@[???]
                       Unresolved local var: intptr_t i@[???] */
  p_Var20 = local_38;
  if ((int)local_38 < argc) {
    p_Var20 = (__class_type_info *)argc;
  }
  local_28 = (undefined4 *)0x0;
                    /* Unresolved local var: Failure * f@[???] */
  iVar23 = argc;
  do {
                    /* try { // try from 0001b7a0 to 0001b7a9 has its CatchHandler @ 0001b7b4 */
    iVar12 = guarded(in_stack_ffffff64);
    local_28 = (undefined4 *)((int)local_28 + iVar12);
    iVar23 = iVar23 + 1;
  } while ((int)p_Var20 + 1 != iVar23);
                    /* try { // try from 0001b7f1 to 0001b7f8 has its CatchHandler @ 0001bb97 */
  local_18 = guarded(in_stack_ffffff64);
  piVar10 = local_20;
                    /* Unresolved local var: int * buf@[???]
                       Unresolved local var: intptr_t total@[???] */
  size = 0xffffffff;
  if (local_20 < 0x40000000) {
    size = (int)local_20 * 4;
  }
                    /* try { // try from 0001b817 to 0001b822 has its CatchHandler @ 0001bbe7 */
  pvVar11 = operator_new__(size);
                    /* Unresolved local var: intptr_t i@[???] */
  local_70 = 0;
  if (0 < (int)piVar10) {
    uVar14 = 0;
    if (local_20 < 8) goto LAB_0001b8d0;
    uVar14 = (uint)local_20 & 0x7ffffff8;
    puVar16 = (undefined8 *)((int)pvVar11 + 0x10);
    auVar24 = *(undefined1 (*) [16])(local_14 + -0xb61d);
    puVar1 = local_14[-0xb619];
    puVar2 = local_14[-0xb618];
    puVar3 = local_14[-0xb617];
    puVar4 = local_14[-0xb616];
    puVar5 = local_14[-0xb625];
    puVar6 = local_14[-0xb624];
    puVar7 = local_14[-0xb623];
    puVar8 = local_14[-0xb622];
    uVar13 = uVar14;
    do {
      iVar22 = auVar24._0_4_;
      auVar32._0_4_ = puVar1 + iVar22;
      iVar25 = auVar24._4_4_;
      auVar32._4_4_ = puVar2 + iVar25;
      uVar18 = auVar24._8_4_;
      iVar26 = auVar24._12_4_;
      auVar32._8_4_ = puVar3 + uVar18;
      auVar32._12_4_ = puVar4 + iVar26;
      puVar16[-2] = CONCAT44(iVar25 * iVar25,iVar22 * iVar22);
      *(int *)(puVar16 + -1) = (int)((auVar24._8_8_ & 0xffffffff) * (ulonglong)uVar18);
      *(int *)((int)puVar16 + -4) = iVar26 * iVar26;
      *puVar16 = CONCAT44((int)auVar32._4_4_ * (int)auVar32._4_4_,
                          (int)auVar32._0_4_ * (int)auVar32._0_4_);
      *(int *)(puVar16 + 1) = (int)((auVar32._8_8_ & 0xffffffff) * (auVar32._8_8_ & 0xffffffff));
      *(int *)((int)puVar16 + 0xc) = (int)auVar32._12_4_ * (int)auVar32._12_4_;
      auVar24._0_4_ = puVar5 + iVar22;
      auVar24._4_4_ = puVar6 + iVar25;
      auVar24._8_4_ = puVar7 + uVar18;
      auVar24._12_4_ = puVar8 + iVar26;
      puVar16 = puVar16 + 4;
      uVar13 = uVar13 - 8;
    } while (uVar13 != 0);
    for (; local_20 != (int *)uVar14; uVar14 = uVar14 + 1) {
LAB_0001b8d0:
      *(uint *)((int)pvVar11 + uVar14 * 4) = uVar14 * uVar14;
    }
    uVar14 = 0;
    local_70 = 0;
    if (7 < local_20) {
      uVar14 = (uint)local_20 & 0x7ffffff8;
      piVar10 = (int *)((int)pvVar11 + 0x10);
      iVar22 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      iVar28 = 0;
      iVar29 = 0;
      iVar30 = 0;
      iVar31 = 0;
      uVar13 = uVar14;
      do {
        iVar28 = iVar28 + piVar10[-4];
        iVar29 = iVar29 + piVar10[-3];
        iVar30 = iVar30 + piVar10[-2];
        iVar31 = iVar31 + piVar10[-1];
        iVar22 = iVar22 + *piVar10;
        iVar25 = iVar25 + piVar10[1];
        iVar26 = iVar26 + piVar10[2];
        iVar27 = iVar27 + piVar10[3];
        piVar10 = piVar10 + 8;
        uVar13 = uVar13 - 8;
      } while (uVar13 != 0);
      local_70 = iVar27 + iVar31 + iVar25 + iVar29 + iVar26 + iVar30 + iVar22 + iVar28;
      if (local_20 == (int *)uVar14) goto LAB_0001b968;
    }
    iVar22 = (argc - uVar14) + 3;
    piVar10 = (int *)((int)pvVar11 + uVar14 * 4);
    do {
      local_70 = local_70 + *piVar10;
      piVar10 = piVar10 + 1;
      iVar22 = iVar22 + -1;
    } while (iVar22 != 0);
  }
LAB_0001b968:
  iVar22 = 0;
  operator_delete__(pvVar11);
  local_31 = 0 < argc;
                    /* Unresolved local var: intptr_t total@[???] */
  v.__begin_ = (pointer)0x0;
  v.__end_ = (pointer)0x0;
  v.field_2.__cap_ = (pointer)0x0;
                    /* Unresolved local var: intptr_t i@[???] */
  if (argc < -3) goto LAB_0001ba9b;
  piVar10 = local_20;
  if ((int)local_20 < 1) {
    piVar10 = (int *)0x0;
  }
  iVar25 = (int)piVar10 + 1;
  iVar22 = 0;
  do {
                    /* Unresolved local var: pointer __end@[???] */
    local_44 = (undefined1  [4])&local_6c;
    local_40 = &local_90;
    local_3c = &v;
    local_90 = iVar22;
    local_6c = v.__end_;
    if (v.__end_ < v.field_2.__cap_) {
                    /* Unresolved local var: _ConstructTransaction __tx@[???] */
      *v.__end_ = iVar22;
      piVar17 = v.__end_ + 1;
    }
    else {
                    /* try { // try from 0001b9e3 to 0001b9f4 has its CatchHandler @ 0001bb7b */
      std::__1::vector<int,_std::__1::allocator<int>_>::emplace_back<int>::anon_class_12_3_81671f78
      ::operator()((anon_class_12_3_81671f78 *)local_44);
      piVar17 = local_6c;
    }
    iVar22 = iVar22 + 5;
    iVar25 = iVar25 + -1;
    v.__end_ = piVar17;
  } while (iVar25 != 0);
                    /* Unresolved local var: size_t i@[???] */
  if ((int)piVar17 - (int)v.__begin_ == 0) {
    iVar22 = 0;
    if (piVar17 == (pointer)0x0) goto LAB_0001ba9b;
  }
  else {
    uVar14 = (int)piVar17 - (int)v.__begin_ >> 2;
    uVar13 = 0;
    iVar22 = 0;
    if (7 < uVar14) {
      uVar13 = uVar14 & 0xfffffff8;
      piVar10 = v.__begin_ + 4;
      iVar22 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      iVar28 = 0;
      iVar29 = 0;
      iVar30 = 0;
      iVar31 = 0;
      uVar18 = uVar13;
      do {
        iVar28 = iVar28 + piVar10[-4];
        iVar29 = iVar29 + piVar10[-3];
        iVar30 = iVar30 + piVar10[-2];
        iVar31 = iVar31 + piVar10[-1];
        iVar22 = iVar22 + *piVar10;
        iVar25 = iVar25 + piVar10[1];
        iVar26 = iVar26 + piVar10[2];
        iVar27 = iVar27 + piVar10[3];
        piVar10 = piVar10 + 8;
        uVar18 = uVar18 - 8;
      } while (uVar18 != 0);
      iVar22 = iVar27 + iVar31 + iVar25 + iVar29 + iVar26 + iVar30 + iVar22 + iVar28;
      if (uVar14 == uVar13) goto LAB_0001ba83;
    }
    iVar25 = uVar14 - uVar13;
    piVar10 = v.__begin_ + uVar13;
    do {
      iVar22 = iVar22 + *piVar10;
      piVar10 = piVar10 + 1;
      iVar25 = iVar25 + -1;
    } while (iVar25 != 0);
  }
LAB_0001ba83:
  v.__end_ = v.__begin_;
                    /* Unresolved local var: size_t __size@[???] */
  operator_delete(v.__begin_,(int)v.field_2.__cap_ - (int)v.__begin_);
LAB_0001ba9b:
  local_30 = local_30 + (int)local_1c + (int)local_24;
  local_1c = (__class_type_info *)d.field_0.__rep_.__s.__data_;
  uVar9 = ZPULL(d.field_0.__rep_.__l.field_0,1,0x1f) & 0x7f;
  if (ZPULL(d.field_0.__rep_.__l.field_0,0,1) != 0) {
    local_1c = (__class_type_info *)d.field_0.__rep_._8_4_;
    uVar9 = d.field_0.__rep_._4_4_;
  }
  uVar14 = local_2c + local_78 + ((int)local_38 + argc + local_68 * 3) * local_68 + local_30 +
           local_7c + local_80 + local_18 + (int)local_28 + iVar15 + iVar22 + local_70 + uVar9 +
           0x448 + (uint)local_31 * 2 + argc * 0x29 + iVar21 + local_74 + local_84 + local_88;
  printf((char *)((int)local_14 + -0x2c5b3),local_1c,uVar14,*(undefined4 *)local_14[-0x17]);
  if (ZPULL(d.field_0.__rep_.__l.field_0,0,1) != 0) {
                    /* Unresolved local var: size_t __size@[???] */
    operator_delete(d.field_0.__rep_.__l.__data_,(uint)d.field_0.__rep_.__l.field_0 & 0xfffffffe);
  }
  *local_8c = *local_8c + -2;
  return uVar14 & 0x7f;
LAB_0001b618:
  local_30 = *(int *)((int)pvVar11 + 0x18) + *(int *)((int)pvVar11 + 0x1c);
  uVar13 = 6;
LAB_0001b62c:
  uVar18 = 0;
                    /* Unresolved local var: intptr_t s@[???]
                       Unresolved local var: intptr_t i@[???] */
  local_24 = (int *)0x0;
  if (uVar13 < 8) {
LAB_0001b6a0:
    do {
      local_24 = (int *)((int)local_24 + *(int *)((int)pvVar11 + uVar18 * 4));
      uVar18 = uVar18 + 1;
    } while (uVar13 != uVar18);
  }
  else {
    uVar18 = uVar13 & 0xfffffff8;
    piVar10 = (int *)((int)pvVar11 + 0x10);
    iVar15 = 0;
    iVar22 = 0;
    iVar25 = 0;
    iVar26 = 0;
    iVar27 = 0;
    iVar28 = 0;
    iVar29 = 0;
    iVar30 = 0;
    uVar19 = uVar18;
    do {
      iVar27 = iVar27 + piVar10[-4];
      iVar28 = iVar28 + piVar10[-3];
      iVar29 = iVar29 + piVar10[-2];
      iVar30 = iVar30 + piVar10[-1];
      iVar15 = iVar15 + *piVar10;
      iVar22 = iVar22 + piVar10[1];
      iVar25 = iVar25 + piVar10[2];
      iVar26 = iVar26 + piVar10[3];
      piVar10 = piVar10 + 8;
      uVar19 = uVar19 - 8;
    } while (uVar19 != 0);
    local_24 = (int *)(iVar26 + iVar30 + iVar22 + iVar28 + iVar25 + iVar29 + iVar15 + iVar27);
    if (uVar13 != uVar18) goto LAB_0001b6a0;
  }
  local_1c = (__class_type_info *)uVar13;
LAB_0001b6f4:
  operator_delete__(pvVar11);
                    /* Unresolved local var: intptr_t viaLambda@[???]
                       Unresolved local var: intptr_t acc@[???]
                       Unresolved local var: intptr_t i@[???] */
  if (argc < -2) {
    local_2c = 5;
  }
  else {
    uVar13 = (uint)((ulonglong)local_2c * (ulonglong)local_68);
    iVar22 = ((int)((ulonglong)local_2c * (ulonglong)local_68 >> 0x20) << 0x1f | uVar13 >> 1) * 3 +
             (argc * 2 + 1) * local_2c + argc * 2 + (uVar13 * argc >> 1) * 0x55555556;
    iVar15 = 5;
    if (5 < iVar22) {
      iVar15 = iVar22;
    }
    local_2c = 0x3c;
    if (iVar15 < 0x3c) {
      local_2c = iVar15;
    }
  }
  goto LAB_0001b752;
}


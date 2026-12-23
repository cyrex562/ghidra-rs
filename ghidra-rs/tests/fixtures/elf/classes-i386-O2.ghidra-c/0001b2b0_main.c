
uint main(intptr_t param_1)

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
  int **__s;
  uint uVar12;
  size_t size;
  uint uVar13;
  int iVar14;
  undefined8 *puVar15;
  uint uVar16;
  uint uVar17;
  __class_type_info *p_Var18;
  int iVar19;
  intptr_t iVar20;
  int iVar22;
  undefined1 auVar21 [16];
  int iVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  undefined1 auVar28 [16];
  int in_stack_ffffff64;
  int local_90;
  int *local_8c;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  uint local_74;
  int local_70;
  int *local_6c;
  uint local_68;
  int *local_64;
  int *local_60;
  int *local_5c;
  int local_58;
  __rep local_54;
  int local_48;
  undefined1 local_44 [4];
  int *local_40;
  int **local_3c;
  __class_type_info *local_38;
  byte local_31;
  int local_30;
  uint local_2c;
  undefined4 *local_28;
  int *local_24;
  int *local_20;
  __class_type_info *local_1c;
  int local_18;
  undefined **local_14;
  
  local_8c = &geo::Shape::live_count;
  geo::Shape::live_count = geo::Shape::live_count + 2;
  INSERT(0,0x1eb702,1,0x1f);
  INSERT(local_54.__l.field_0,0,0,1);
                    /* try { // try from 0001b2e5 to 0001b2f9 has its CatchHandler @ 0001bbe5 */
  local_14 = &__DT_PLTGOT;
  std::__1::to_string(param_1);
  if (((byte)local_44[0] & 1) == 0) {
    piVar10 = (int *)((uint)local_44 >> 1 & 0x7f);
    __s = (int **)(local_44 + 1);
  }
  else {
    piVar10 = local_40;
    __s = local_3c;
  }
                    /* try { // try from 0001b30f to 0001b31f has its CatchHandler @ 0001bbc2 */
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::append
            ((basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_> *)
             &local_54.__s,(value_type *)__s,(size_type)piVar10);
  if (((byte)local_44[0] & 1) != 0) {
    operator_delete(local_3c,(uint)local_44 & 0xfffffffe);
  }
                    /* try { // try from 0001b33b to 0001b3d7 has its CatchHandler @ 0001bbe7 */
  local_28 = operator_new(0x10);
  local_28[1] = 10;
  local_48 = geo::Shape::live_count;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *local_28 = &PTR__Shape_0003c6e8;
  local_2c = param_1 + 2;
  local_28[2] = local_2c;
  local_28[3] = 3;
  piVar10 = operator_new(0x14);
  local_68 = param_1 + 1;
  piVar10[1] = 0xb;
  piVar10[2] = local_68;
  piVar10[3] = local_68;
  *piVar10 = (int)&PTR__Shape_0003c75c;
  local_30 = local_48 + 2;
  geo::Shape::live_count = local_30;
  piVar10[4] = local_68;
  local_24 = operator_new(0xc);
  static_ptr = local_28;
  local_24[1] = 0xc;
  *local_24 = (int)&PTR__Shape_0003c734;
  local_48 = local_48 + 3;
  geo::Shape::live_count = local_48;
  local_24[2] = param_1;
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
  p_Var18 = local_1c;
  if (pvVar11 == (void *)0x0) {
    pvVar11 = __dynamic_cast(piVar10,local_1c,(__class_type_info *)&geo::Rect::typeinfo,0);
    local_84 = 200;
    if (pvVar11 == (void *)0x0) {
      pvVar11 = __dynamic_cast(local_20,p_Var18,(__class_type_info *)&geo::Circle::typeinfo,0);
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
  pvVar11 = __dynamic_cast(local_24,p_Var18,local_38,0);
  if (pvVar11 == (void *)0x0) {
    pvVar11 = __dynamic_cast(piVar10,p_Var18,(__class_type_info *)&geo::Rect::typeinfo,0);
    local_80 = 200;
    if (pvVar11 == (void *)0x0) {
      pvVar11 = __dynamic_cast(piVar10,p_Var18,(__class_type_info *)&geo::Circle::typeinfo,0);
      local_80 = 300;
      if (pvVar11 == (void *)0x0) {
        local_80 = 0;
      }
    }
  }
  else {
    local_80 = *(int *)((int)pvVar11 + 0x10) + 100;
  }
  geo::Shape::live_count = local_30;
  operator_delete(local_28,0x10);
  (**(code **)(*local_20 + 4))(local_20);
  (**(code **)(*piVar10 + 4))(piVar10);
  local_7c = geo::Shape::live_count;
                    /* try { // try from 0001b57e to 0001b58a has its CatchHandler @ 0001bbe7 */
  pvVar11 = operator_new__(0x20);
  uVar13 = local_2c;
  local_58 = local_2c + param_1;
  local_20 = (int *)(param_1 + 3);
  local_28 = (undefined4 *)(param_1 * param_1 + local_2c);
  local_38 = (__class_type_info *)(param_1 + 5);
  if (-5 < param_1) {
    iVar14 = param_1 + 4;
    if (iVar14 < 1) {
      iVar14 = 0;
    }
    iVar19 = 0;
    uVar12 = 0;
    do {
      if (uVar12 == 8) {
        local_1c = (__class_type_info *)0x8;
        if (iVar14 == 0) goto LAB_0001b618;
      }
      else {
        local_1c = (__class_type_info *)(uVar12 + 1);
        *(int *)((int)pvVar11 + uVar12 * 4) = iVar19;
        if (iVar14 == 0) {
          if ((int)uVar12 < 0) {
            local_30 = 0;
          }
          else {
            local_30 = *(int *)((int)pvVar11 + uVar12 * 4);
            local_1c = (__class_type_info *)0x0;
            if (uVar12 != 0) {
              local_30 = local_30 + *(int *)((int)pvVar11 + uVar12 * 4 + -4);
              uVar12 = uVar12 - 1;
              local_24 = (int *)0x0;
              if (uVar12 != 0) goto LAB_0001b62c;
              goto LAB_0001b6f4;
            }
          }
          local_24 = (int *)0x0;
          goto LAB_0001b6f4;
        }
      }
      iVar14 = iVar14 + -1;
      iVar19 = iVar19 + 3;
      uVar12 = (uint)local_1c;
    } while( true );
  }
  operator_delete__(pvVar11);
  local_2c = 5;
  local_24 = (int *)0x0;
  local_1c = (__class_type_info *)0x0;
  local_30 = 0;
LAB_0001b752:
  local_58 = (uVar13 + param_1) * (int)local_20;
  local_78 = (int)local_28 * 3;
  uVar13 = 0xfa;
  if ((uint)(param_1 * 100) < 0xfa) {
    uVar13 = param_1 * 100;
  }
  local_74 = 0x32;
  if (0 < param_1) {
    local_74 = uVar13;
  }
  p_Var18 = local_38;
  if ((int)local_38 < param_1) {
    p_Var18 = (__class_type_info *)param_1;
  }
  local_28 = (undefined4 *)0x0;
  iVar20 = param_1;
  do {
                    /* try { // try from 0001b7a0 to 0001b7a9 has its CatchHandler @ 0001b7b4 */
    iVar14 = guarded(in_stack_ffffff64);
    local_28 = (undefined4 *)((int)local_28 + iVar14);
    iVar20 = iVar20 + 1;
  } while ((int)p_Var18 + 1 != iVar20);
                    /* try { // try from 0001b7f1 to 0001b7f8 has its CatchHandler @ 0001bb97 */
  local_18 = guarded(in_stack_ffffff64);
  piVar10 = local_20;
  size = 0xffffffff;
  if (local_20 < 0x40000000) {
    size = (int)local_20 * 4;
  }
                    /* try { // try from 0001b817 to 0001b822 has its CatchHandler @ 0001bbe7 */
  pvVar11 = operator_new__(size);
  local_70 = 0;
  if (0 < (int)piVar10) {
    uVar13 = 0;
    if (local_20 < 8) goto LAB_0001b8d0;
    uVar13 = (uint)local_20 & 0x7ffffff8;
    puVar15 = (undefined8 *)((int)pvVar11 + 0x10);
    auVar21 = *(undefined1 (*) [16])(local_14 + -0xb61d);
    puVar1 = local_14[-0xb619];
    puVar2 = local_14[-0xb618];
    puVar3 = local_14[-0xb617];
    puVar4 = local_14[-0xb616];
    puVar5 = local_14[-0xb625];
    puVar6 = local_14[-0xb624];
    puVar7 = local_14[-0xb623];
    puVar8 = local_14[-0xb622];
    uVar12 = uVar13;
    do {
      iVar14 = auVar21._0_4_;
      auVar28._0_4_ = puVar1 + iVar14;
      iVar19 = auVar21._4_4_;
      auVar28._4_4_ = puVar2 + iVar19;
      uVar16 = auVar21._8_4_;
      iVar22 = auVar21._12_4_;
      auVar28._8_4_ = puVar3 + uVar16;
      auVar28._12_4_ = puVar4 + iVar22;
      puVar15[-2] = CONCAT44(iVar19 * iVar19,iVar14 * iVar14);
      *(int *)(puVar15 + -1) = (int)((auVar21._8_8_ & 0xffffffff) * (ulonglong)uVar16);
      *(int *)((int)puVar15 + -4) = iVar22 * iVar22;
      *puVar15 = CONCAT44((int)auVar28._4_4_ * (int)auVar28._4_4_,
                          (int)auVar28._0_4_ * (int)auVar28._0_4_);
      *(int *)(puVar15 + 1) = (int)((auVar28._8_8_ & 0xffffffff) * (auVar28._8_8_ & 0xffffffff));
      *(int *)((int)puVar15 + 0xc) = (int)auVar28._12_4_ * (int)auVar28._12_4_;
      auVar21._0_4_ = puVar5 + iVar14;
      auVar21._4_4_ = puVar6 + iVar19;
      auVar21._8_4_ = puVar7 + uVar16;
      auVar21._12_4_ = puVar8 + iVar22;
      puVar15 = puVar15 + 4;
      uVar12 = uVar12 - 8;
    } while (uVar12 != 0);
    for (; local_20 != (int *)uVar13; uVar13 = uVar13 + 1) {
LAB_0001b8d0:
      *(uint *)((int)pvVar11 + uVar13 * 4) = uVar13 * uVar13;
    }
    uVar13 = 0;
    local_70 = 0;
    if (7 < local_20) {
      uVar13 = (uint)local_20 & 0x7ffffff8;
      piVar10 = (int *)((int)pvVar11 + 0x10);
      iVar14 = 0;
      iVar19 = 0;
      iVar22 = 0;
      iVar23 = 0;
      iVar24 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      uVar12 = uVar13;
      do {
        iVar24 = iVar24 + piVar10[-4];
        iVar25 = iVar25 + piVar10[-3];
        iVar26 = iVar26 + piVar10[-2];
        iVar27 = iVar27 + piVar10[-1];
        iVar14 = iVar14 + *piVar10;
        iVar19 = iVar19 + piVar10[1];
        iVar22 = iVar22 + piVar10[2];
        iVar23 = iVar23 + piVar10[3];
        piVar10 = piVar10 + 8;
        uVar12 = uVar12 - 8;
      } while (uVar12 != 0);
      local_70 = iVar23 + iVar27 + iVar19 + iVar25 + iVar22 + iVar26 + iVar14 + iVar24;
      if (local_20 == (int *)uVar13) goto LAB_0001b968;
    }
    iVar14 = (param_1 - uVar13) + 3;
    piVar10 = (int *)((int)pvVar11 + uVar13 * 4);
    do {
      local_70 = local_70 + *piVar10;
      piVar10 = piVar10 + 1;
      iVar14 = iVar14 + -1;
    } while (iVar14 != 0);
  }
LAB_0001b968:
  iVar14 = 0;
  operator_delete__(pvVar11);
  local_31 = 0 < param_1;
  local_64 = (int *)0x0;
  local_60 = (int *)0x0;
  local_5c = (int *)0x0;
  if (param_1 < -3) goto LAB_0001ba9b;
  piVar10 = local_20;
  if ((int)local_20 < 1) {
    piVar10 = (int *)0x0;
  }
  iVar19 = (int)piVar10 + 1;
  iVar14 = 0;
  do {
    local_44 = (undefined1  [4])&local_6c;
    local_40 = &local_90;
    local_3c = &local_64;
    local_90 = iVar14;
    local_6c = local_60;
    if (local_60 < local_5c) {
      *local_60 = iVar14;
      local_60 = local_60 + 1;
    }
    else {
                    /* try { // try from 0001b9e3 to 0001b9f4 has its CatchHandler @ 0001bb7b */
      std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
                ((_lambda___2_ *)local_44);
      local_60 = local_6c;
    }
    iVar14 = iVar14 + 5;
    iVar19 = iVar19 + -1;
  } while (iVar19 != 0);
  if ((int)local_60 - (int)local_64 == 0) {
    iVar14 = 0;
    if (local_60 == (int *)0x0) goto LAB_0001ba9b;
  }
  else {
    uVar13 = (int)local_60 - (int)local_64 >> 2;
    uVar12 = 0;
    iVar14 = 0;
    if (7 < uVar13) {
      uVar12 = uVar13 & 0xfffffff8;
      piVar10 = local_64 + 4;
      iVar14 = 0;
      iVar19 = 0;
      iVar22 = 0;
      iVar23 = 0;
      iVar24 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      uVar16 = uVar12;
      do {
        iVar24 = iVar24 + piVar10[-4];
        iVar25 = iVar25 + piVar10[-3];
        iVar26 = iVar26 + piVar10[-2];
        iVar27 = iVar27 + piVar10[-1];
        iVar14 = iVar14 + *piVar10;
        iVar19 = iVar19 + piVar10[1];
        iVar22 = iVar22 + piVar10[2];
        iVar23 = iVar23 + piVar10[3];
        piVar10 = piVar10 + 8;
        uVar16 = uVar16 - 8;
      } while (uVar16 != 0);
      iVar14 = iVar23 + iVar27 + iVar19 + iVar25 + iVar22 + iVar26 + iVar14 + iVar24;
      if (uVar13 == uVar12) goto LAB_0001ba83;
    }
    iVar19 = uVar13 - uVar12;
    piVar10 = local_64 + uVar12;
    do {
      iVar14 = iVar14 + *piVar10;
      piVar10 = piVar10 + 1;
      iVar19 = iVar19 + -1;
    } while (iVar19 != 0);
  }
LAB_0001ba83:
  local_60 = local_64;
  operator_delete(local_64,(int)local_5c - (int)local_64);
LAB_0001ba9b:
  local_30 = local_30 + (int)local_1c + (int)local_24;
  local_1c = (__class_type_info *)local_54.__s.__data_;
  uVar9 = ZPULL(local_54.__l.field_0,1,0x1f) & 0x7f;
  if (ZPULL(local_54.__l.field_0,0,1) != 0) {
    local_1c = (__class_type_info *)local_54._8_4_;
    uVar9 = local_54._4_4_;
  }
  uVar13 = local_2c + local_78 + ((int)local_38 + param_1 + local_68 * 3) * local_68 + local_30 +
           local_7c + local_80 + local_18 + (int)local_28 + local_58 + iVar14 + local_70 + uVar9 +
           0x448 + (uint)local_31 * 2 + param_1 * 0x29 + local_48 + local_74 + local_84 + local_88;
  printf((char *)((int)local_14 + -0x2c5b3),local_1c,uVar13,*(undefined4 *)local_14[-0x17]);
  if (ZPULL(local_54.__l.field_0,0,1) != 0) {
    operator_delete(local_54.__l.__data_,(uint)local_54.__l.field_0 & 0xfffffffe);
  }
  *local_8c = *local_8c + -2;
  return uVar13 & 0x7f;
LAB_0001b618:
  local_30 = *(int *)((int)pvVar11 + 0x18) + *(int *)((int)pvVar11 + 0x1c);
  uVar12 = 6;
LAB_0001b62c:
  uVar16 = 0;
  local_24 = (int *)0x0;
  if (uVar12 < 8) {
LAB_0001b6a0:
    do {
      local_24 = (int *)((int)local_24 + *(int *)((int)pvVar11 + uVar16 * 4));
      uVar16 = uVar16 + 1;
    } while (uVar12 != uVar16);
  }
  else {
    uVar16 = uVar12 & 0xfffffff8;
    piVar10 = (int *)((int)pvVar11 + 0x10);
    iVar14 = 0;
    iVar19 = 0;
    iVar22 = 0;
    iVar23 = 0;
    iVar24 = 0;
    iVar25 = 0;
    iVar26 = 0;
    iVar27 = 0;
    uVar17 = uVar16;
    do {
      iVar24 = iVar24 + piVar10[-4];
      iVar25 = iVar25 + piVar10[-3];
      iVar26 = iVar26 + piVar10[-2];
      iVar27 = iVar27 + piVar10[-1];
      iVar14 = iVar14 + *piVar10;
      iVar19 = iVar19 + piVar10[1];
      iVar22 = iVar22 + piVar10[2];
      iVar23 = iVar23 + piVar10[3];
      piVar10 = piVar10 + 8;
      uVar17 = uVar17 - 8;
    } while (uVar17 != 0);
    local_24 = (int *)(iVar23 + iVar27 + iVar19 + iVar25 + iVar22 + iVar26 + iVar14 + iVar24);
    if (uVar12 != uVar16) goto LAB_0001b6a0;
  }
  local_1c = (__class_type_info *)uVar12;
LAB_0001b6f4:
  operator_delete__(pvVar11);
  if (param_1 < -2) {
    local_2c = 5;
  }
  else {
    uVar12 = (uint)((ulonglong)local_2c * (ulonglong)local_68);
    iVar19 = ((int)((ulonglong)local_2c * (ulonglong)local_68 >> 0x20) << 0x1f | uVar12 >> 1) * 3 +
             (param_1 * 2 + 1) * local_2c + param_1 * 2 + (uVar12 * param_1 >> 1) * 0x55555556;
    iVar14 = 5;
    if (5 < iVar19) {
      iVar14 = iVar19;
    }
    local_2c = 0x3c;
    if (iVar14 < 0x3c) {
      local_2c = iVar14;
    }
  }
  goto LAB_0001b752;
}


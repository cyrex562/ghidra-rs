
uint main(intptr_t param_1)

{
  undefined4 *static_ptr;
  int *piVar1;
  int *static_ptr_00;
  void *pvVar2;
  undefined1 (*pauVar3) [16];
  int iVar4;
  size_t size;
  undefined4 __s;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  undefined4 uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  undefined1 (*pauVar16) [16];
  uint uVar17;
  uint uVar18;
  intptr_t iVar19;
  uint uVar20;
  uint uVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  bool bVar26;
  undefined8 uVar27;
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  int local_7c;
  uint local_78;
  int local_60;
  int local_58;
  __rep local_50;
  int local_44;
  undefined1 (*local_40) [16];
  undefined1 (*local_3c) [16];
  undefined1 (*local_38) [16];
  undefined1 (*local_34) [16];
  __rep local_30;
  
  geo::Shape::live_count = geo::Shape::live_count + 2;
  INSERT(0,0x1eb702,1,0x1f);
  INSERT(local_50.__l.field_0,0,0,1);
  std::__1::to_string((string *)&local_30.__s,param_1);
  uVar12 = local_30._4_4_;
  __s = local_30._8_4_;
  if (ZPULL(local_30.__l.field_0,0,1) == 0) {
    __s = (uint)&local_30 | 1;
    uVar12 = ZPULL(local_30.__l.field_0,1,0x1f) & 0x7f;
  }
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::append
            ((basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_> *)
             &local_50.__s,(value_type *)__s,uVar12);
  if (ZPULL(local_30.__l.field_0,0,1) != 0) {
    operator_delete(local_30.__l.__data_,(uint)local_30.__l.field_0 & 0xfffffffe);
  }
  static_ptr = operator_new(0x10);
  iVar5 = geo::Shape::live_count;
  uVar21 = param_1 + 2;
  static_ptr[1] = 10;
  static_ptr[2] = uVar21;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *static_ptr = &PTR__Shape_000542a8;
  static_ptr[3] = 3;
  piVar1 = operator_new(0x14);
  iVar23 = iVar5 + 2;
  uVar13 = param_1 + 1;
  geo::Shape::live_count = iVar23;
  piVar1[1] = 0xb;
  piVar1[2] = uVar13;
  *piVar1 = (int)&PTR__Shape_0005431c;
  piVar1[3] = uVar13;
  piVar1[4] = uVar13;
  static_ptr_00 = operator_new(0xc);
  iVar5 = iVar5 + 3;
  geo::Shape::live_count = iVar5;
  *static_ptr_00 = (int)&PTR__Shape_000542f4;
  static_ptr_00[1] = 0xc;
  static_ptr_00[2] = param_1;
  pvVar2 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                          (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar2 == (void *)0x0) {
    pvVar2 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                            (__class_type_info *)&geo::Rect::typeinfo,0);
    iVar6 = 200;
    if (pvVar2 == (void *)0x0) {
      pvVar2 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                              (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar6 = 0;
      if (pvVar2 != (void *)0x0) {
        iVar6 = 300;
      }
    }
  }
  else {
    iVar6 = *(int *)((int)pvVar2 + 0x10) + 100;
  }
  pvVar2 = __dynamic_cast(piVar1,(__class_type_info *)&geo::Shape::typeinfo,
                          (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar2 == (void *)0x0) {
    pvVar2 = __dynamic_cast(piVar1,(__class_type_info *)&geo::Shape::typeinfo,
                            (__class_type_info *)&geo::Rect::typeinfo,0);
    iVar7 = 200;
    if (pvVar2 == (void *)0x0) {
      pvVar2 = __dynamic_cast(piVar1,(__class_type_info *)&geo::Shape::typeinfo,
                              (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar7 = 0;
      if (pvVar2 != (void *)0x0) {
        iVar7 = 300;
      }
    }
  }
  else {
    iVar7 = *(int *)((int)pvVar2 + 0x10) + 100;
  }
  pvVar2 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                          (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar2 == (void *)0x0) {
    pvVar2 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                            (__class_type_info *)&geo::Rect::typeinfo,0);
    iVar8 = 200;
    if (pvVar2 == (void *)0x0) {
      pvVar2 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                              (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar8 = 0;
      if (pvVar2 != (void *)0x0) {
        iVar8 = 300;
      }
    }
  }
  else {
    iVar8 = *(int *)((int)pvVar2 + 0x10) + 100;
  }
  geo::Shape::live_count = iVar23;
  operator_delete(static_ptr,0x10);
  (**(code **)(*piVar1 + 4))(piVar1);
  (**(code **)(*static_ptr_00 + 4))(static_ptr_00);
  iVar23 = geo::Shape::live_count;
  pauVar3 = operator_new__(0x20);
  iVar24 = param_1 + 5;
  if (param_1 < -4) {
    operator_delete__(pauVar3);
    local_7c = 5;
    local_58 = 0;
    local_78 = 0;
    local_60 = 0;
  }
  else {
    local_78 = 0;
    iVar14 = 0;
    iVar9 = (param_1 + 4U & ~((int)(param_1 + 4U) >> 0x1f)) + 1;
    do {
      uVar10 = 8;
      if (local_78 != 8) {
        *(int *)(*pauVar3 + local_78 * 4) = iVar14;
        uVar10 = local_78 + 1;
      }
      local_78 = uVar10;
      iVar14 = iVar14 + 3;
      iVar9 = iVar9 + -1;
    } while (iVar9 != 0);
    if ((int)local_78 < 1) {
      local_60 = 0;
      local_58 = 0;
    }
    else {
      local_60 = *(int *)(pauVar3[-1] + local_78 * 4 + 0xc);
      uVar10 = 0;
      local_58 = 0;
      if (local_78 != 1) {
        uVar10 = local_78 - 2;
        local_60 = *(int *)(pauVar3[-1] + local_78 * 4 + 8) + local_60;
        if (uVar10 == 0) {
          uVar10 = 0;
        }
        else {
          uVar20 = 0;
          local_58 = 0;
          if (3 < uVar10) {
            uVar20 = uVar10 & 0xfffffffc;
            auVar28 = (undefined1  [16])0x0;
            uVar15 = uVar20;
            pauVar16 = pauVar3;
            do {
              auVar29 = *pauVar16;
              pauVar16 = pauVar16 + 1;
              uVar15 = uVar15 - 4;
              auVar28 = VectorAdd(auVar29,auVar28,4);
            } while (uVar15 != 0);
            uVar27 = VectorAdd(auVar28._0_8_,auVar28._8_8_,4);
            local_58 = (int)uVar27 + (int)((ulonglong)uVar27 >> 0x20);
            if (uVar10 == uVar20) goto LAB_0002498c;
          }
          iVar9 = (local_78 - uVar20) + -2;
          piVar1 = (int *)(*pauVar3 + uVar20 * 4);
          do {
            iVar9 = iVar9 + -1;
            local_58 = *piVar1 + local_58;
            piVar1 = piVar1 + 1;
          } while (iVar9 != 0);
        }
      }
LAB_0002498c:
      local_78 = uVar10;
    }
    operator_delete__(pauVar3);
    if (param_1 < -2) {
      local_7c = 5;
    }
    else {
      uVar20 = (uint)((ulonglong)uVar13 * (ulonglong)uVar21);
      uVar10 = uVar20 >> 1;
      local_7c = (uVar20 * param_1 >> 1) * 0x55555556 +
                 (param_1 << 1 | 1U) * uVar21 + param_1 * 2 +
                 ((uint)((byte)((ulonglong)uVar13 * (ulonglong)uVar21 >> 0x20) & 1) << 0x1f | uVar10
                 ) + uVar10 * 2;
      if (local_7c < 6) {
        local_7c = 5;
      }
      if (0x3b < local_7c) {
        local_7c = 0x3c;
      }
    }
  }
  uVar20 = param_1 + 3;
  uVar10 = param_1 * 100;
  iVar9 = 0;
  if (0xf9 < uVar10) {
    uVar10 = 0xfa;
  }
  if (param_1 < 1) {
    uVar10 = 0x32;
  }
  iVar14 = iVar24;
  if (iVar24 < param_1) {
    iVar14 = param_1;
  }
  iVar19 = param_1;
  do {
    iVar4 = guarded(iVar19);
    iVar19 = iVar19 + 1;
    iVar9 = iVar4 + iVar9;
  } while (iVar14 + 1 != iVar19);
  iVar14 = guarded(param_1 * 200 + 0x68);
  size = uVar20 * 4;
  if (0x3ffffffe < uVar20 && param_1 != 0x3ffffffc) {
    size = 0xffffffff;
  }
  pauVar3 = operator_new__(size);
  iVar22 = 0;
  iVar4 = 0;
  if (0 < (int)uVar20) {
    uVar15 = 0;
    if (uVar20 < 4) goto LAB_00024b80;
    auVar28._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar28._0_8_ = 0x400000004;
    auVar29._8_8_ = 0x300000002;
    auVar29._0_8_ = 0x100000000;
    uVar15 = uVar20 & 0x7ffffffc;
    pauVar16 = pauVar3;
    uVar18 = uVar15;
    do {
      auVar30 = VectorMultiply(auVar29,auVar29,4);
      uVar18 = uVar18 - 4;
      auVar29 = VectorAdd(auVar29,*(undefined1 (*) [16])(auVar28 << 0x40 | auVar28),4);
      *(longlong *)*pauVar16 = auVar30._0_8_;
      *(longlong *)(*pauVar16 + 8) = auVar30._8_8_;
      pauVar16 = pauVar16 + 1;
    } while (uVar18 != 0);
    for (; uVar20 != uVar15; uVar15 = uVar15 + 1) {
LAB_00024b80:
      *(uint *)(*pauVar3 + uVar15 * 4) = uVar15 * uVar15;
    }
    uVar15 = 0;
    iVar4 = 0;
    if (3 < uVar20) {
      uVar15 = uVar20 & 0x7ffffffc;
      auVar28 = (undefined1  [16])0x0;
      pauVar16 = pauVar3;
      uVar18 = uVar15;
      do {
        auVar29 = *pauVar16;
        pauVar16 = pauVar16 + 1;
        uVar18 = uVar18 - 4;
        auVar28 = VectorAdd(auVar29,auVar28,4);
      } while (uVar18 != 0);
      uVar27 = VectorAdd(auVar28._0_8_,auVar28._8_8_,4);
      iVar4 = (int)uVar27 + (int)((ulonglong)uVar27 >> 0x20);
      if (uVar20 == uVar15) goto LAB_00024bf8;
    }
    iVar11 = (param_1 - uVar15) + 3;
    piVar1 = (int *)(*pauVar3 + uVar15 * 4);
    do {
      iVar11 = iVar11 + -1;
      iVar4 = *piVar1 + iVar4;
      piVar1 = piVar1 + 1;
    } while (iVar11 != 0);
  }
LAB_00024bf8:
  operator_delete__(pauVar3);
  iVar11 = 4;
  if (0 < param_1) {
    iVar11 = 6;
  }
  local_38 = (undefined1 (*) [16])0x0;
  local_3c = (undefined1 (*) [16])0x0;
  local_40 = (undefined1 (*) [16])0x0;
  if (param_1 < -3) goto LAB_00024d34;
  iVar22 = (uVar20 & ~((int)uVar20 >> 0x1f)) + 1;
  iVar25 = 0;
  do {
    local_44 = iVar25;
    local_34 = local_3c;
    local_30.__l.field_0 = (anon_struct_4_2_1db05d02_for___long_0)&local_34;
    local_30.__l.__size_ = (size_type)&local_44;
    local_30.__l.__data_ = (pointer)&local_40;
    if (local_3c < local_38) {
      *(int *)*local_3c = iVar25;
      local_3c = (undefined1 (*) [16])(*local_3c + 4);
    }
    else {
      std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
                ((_lambda___2_ *)&local_30.__s);
      local_3c = local_34;
    }
    iVar25 = iVar25 + 5;
    iVar22 = iVar22 + -1;
  } while (iVar22 != 0);
  if (local_3c == local_40) {
    iVar22 = 0;
    if (local_3c == (undefined1 (*) [16])0x0) goto LAB_00024d34;
  }
  else {
    uVar18 = 0;
    uVar15 = (int)local_3c - (int)local_40 >> 2;
    iVar22 = 0;
    if (3 < uVar15) {
      uVar18 = uVar15 & 0xfffffffc;
      auVar28 = (undefined1  [16])0x0;
      uVar17 = uVar18;
      pauVar3 = local_40;
      do {
        auVar29 = *pauVar3;
        pauVar3 = pauVar3 + 1;
        uVar17 = uVar17 - 4;
        auVar28 = VectorAdd(auVar29,auVar28,4);
      } while (uVar17 != 0);
      uVar27 = VectorAdd(auVar28._0_8_,auVar28._8_8_,4);
      iVar22 = (int)uVar27 + (int)((ulonglong)uVar27 >> 0x20);
      if (uVar15 == uVar18) goto LAB_00024d24;
    }
    iVar25 = uVar15 - uVar18;
    piVar1 = (int *)(*local_40 + uVar18 * 4);
    do {
      iVar25 = iVar25 + -1;
      iVar22 = *piVar1 + iVar22;
      piVar1 = piVar1 + 1;
    } while (iVar25 != 0);
  }
LAB_00024d24:
  local_3c = local_40;
  operator_delete(local_40,(int)local_38 - (int)local_40);
LAB_00024d34:
  bVar26 = ZPULL(local_50.__l.field_0,0,1) == 0;
  if (bVar26) {
    local_50.__l.__size_ = ZPULL(local_50.__l.field_0,1,0x1f) & 0x7f;
  }
  uVar13 = local_60 + local_78 + local_58 +
           local_7c + (iVar24 + param_1 + uVar13 * 3) * uVar13 + (param_1 * param_1 + uVar21) * 3 +
           (uVar21 + param_1) * uVar20 + local_50.__l.__size_ + iVar22 + iVar4 +
           iVar14 + iVar9 + iVar23 + iVar8 +
           iVar7 + iVar6 + iVar5 + uVar10 + iVar11 + param_1 * 0x29 + 0x444;
  uVar12 = local_50._8_4_;
  if (bVar26) {
    uVar12 = (uint)&local_50 | 1;
  }
  printf("%s total=%d live=%d\n",uVar12,uVar13,geo::Shape::live_count);
  if (ZPULL(local_50.__l.field_0,0,1) != 0) {
    operator_delete(local_50.__l.__data_,(uint)local_50.__l.field_0 & 0xfffffffe);
  }
  geo::Shape::live_count = geo::Shape::live_count + -2;
  return uVar13 & 0x7f;
}


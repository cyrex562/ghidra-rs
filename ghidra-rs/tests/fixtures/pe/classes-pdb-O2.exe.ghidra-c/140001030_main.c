
int __cdecl main(int param_1,char **param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  longlong *plVar3;
  longlong *plVar4;
  void *pvVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  ulong64 uVar9;
  ulonglong uVar10;
  int iVar11;
  int *piVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  undefined8 uVar19;
  ulonglong uVar20;
  uint uVar21;
  int iVar22;
  uint uVar23;
  int iVar24;
  int iVar25;
  uint uVar26;
  uint uVar27;
  int iVar28;
  int iVar29;
  int *local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  undefined1 local_d8 [16];
  int *local_c8;
  int local_bc;
  int local_b8;
  uint local_b4;
  uint local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>_u_0 local_a0;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>_u_0 local_88;
  int local_6c;
  int local_68;
  int local_64;
  int local_60;
  int local_5c;
  ulonglong local_58;
  int local_50;
  int local_4c;
  int local_48;
  byte local_41;
  
  __main();
  geo::Shape::live_count = geo::Shape::live_count + 2;
  local_a0.__padding1_917_ =
       (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
        )0x4;
  local_a0._1_2_ = 0x3d6e;
  local_a0._3_1_ = 0;
  std::__1::to_string((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
                      &local_88.__padding1_917_,param_1);
  uVar19 = (ulonglong)local_88._0_8_ >> 1 & 0x7f;
  uVar1 = (longlong)&local_88.__rep_ + 1;
  if ((local_88._0_8_ & 1) != 0) {
    uVar19 = local_88._8_8_;
    uVar1 = local_88._16_8_;
  }
  std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::append
            ((basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *)
             &local_a0.__padding1_917_,(char *)uVar1,uVar19);
  if ((local_88._0_8_ & 1) != 0) {
    operator_delete((void *)local_88._16_8_);
  }
  puVar2 = operator_new(0x18);
  uVar26 = param_1 + 2;
  *(undefined4 *)(puVar2 + 1) = 10;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *puVar2 = &PTR__Shape_140055058;
  *(uint *)((longlong)puVar2 + 0xc) = uVar26;
  *(undefined4 *)(puVar2 + 2) = 3;
  plVar3 = operator_new(0x18);
  uVar6 = param_1 + 1;
  local_e8 = (ulonglong)uVar6;
  *(undefined4 *)(plVar3 + 1) = 0xb;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *(uint *)((longlong)plVar3 + 0xc) = uVar6;
  *(uint *)(plVar3 + 2) = uVar6;
  *plVar3 = (longlong)&PTR__Shape_140055248;
  *(uint *)((longlong)plVar3 + 0x14) = uVar6;
  plVar4 = operator_new(0x10);
  *(undefined4 *)(plVar4 + 1) = 0xc;
  iVar28 = geo::Shape::live_count;
  local_6c = geo::Shape::live_count + 1;
  geo::Shape::live_count = local_6c;
  *plVar4 = (longlong)&PTR__Shape_140055110;
  *(int *)((longlong)plVar4 + 0xc) = param_1;
  local_58 = (ulonglong)(uint)param_1;
  pvVar5 = __dynamic_cast(puVar2,(__class_type_info *)&_ZTIN3geo5ShapeE,
                          (__class_type_info *)&_ZTIN3geo6SquareE,0);
  if (pvVar5 == (void *)0x0) {
    pvVar5 = __dynamic_cast(puVar2,(__class_type_info *)&_ZTIN3geo5ShapeE,
                            (__class_type_info *)&_ZTIN3geo4RectE,0);
    local_68 = 200;
    if (pvVar5 == (void *)0x0) {
      pvVar5 = __dynamic_cast(puVar2,(__class_type_info *)&_ZTIN3geo5ShapeE,
                              (__class_type_info *)&_ZTIN3geo6CircleE,0);
      local_68 = 300;
      if (pvVar5 == (void *)0x0) {
        local_68 = 0;
      }
    }
  }
  else {
    local_68 = *(int *)((longlong)pvVar5 + 0x14) + 100;
  }
  pvVar5 = __dynamic_cast(plVar3,(__class_type_info *)&_ZTIN3geo5ShapeE,
                          (__class_type_info *)&_ZTIN3geo6SquareE,0);
  if (pvVar5 == (void *)0x0) {
    pvVar5 = __dynamic_cast(plVar3,(__class_type_info *)&_ZTIN3geo5ShapeE,
                            (__class_type_info *)&_ZTIN3geo4RectE,0);
    iVar24 = 200;
    if (pvVar5 == (void *)0x0) {
      pvVar5 = __dynamic_cast(plVar3,(__class_type_info *)&_ZTIN3geo5ShapeE,
                              (__class_type_info *)&_ZTIN3geo6CircleE,0);
      iVar24 = 300;
      if (pvVar5 == (void *)0x0) {
        iVar24 = 0;
      }
    }
  }
  else {
    iVar24 = *(int *)((longlong)pvVar5 + 0x14) + 100;
  }
  pvVar5 = __dynamic_cast(plVar4,(__class_type_info *)&_ZTIN3geo5ShapeE,
                          (__class_type_info *)&_ZTIN3geo6SquareE,0);
  local_64 = iVar24;
  if (pvVar5 == (void *)0x0) {
    pvVar5 = __dynamic_cast(plVar4,(__class_type_info *)&_ZTIN3geo5ShapeE,
                            (__class_type_info *)&_ZTIN3geo4RectE,0);
    local_60 = 200;
    if (pvVar5 == (void *)0x0) {
      pvVar5 = __dynamic_cast(plVar4,(__class_type_info *)&_ZTIN3geo5ShapeE,
                              (__class_type_info *)&_ZTIN3geo6CircleE,0);
      local_60 = 300;
      if (pvVar5 == (void *)0x0) {
        local_60 = 0;
      }
    }
  }
  else {
    local_60 = *(int *)((longlong)pvVar5 + 0x14) + 100;
  }
  uVar10 = local_58;
  iVar24 = (int)local_58;
  local_50 = iVar24 + uVar26;
  *(int *)((longlong)puVar2 + 0xc) = local_50;
  uVar6 = iVar24 + 3;
  *(uint *)(puVar2 + 2) = uVar6;
  *puVar2 = &PTR__Shape_1400550d8;
  geo::Shape::live_count = iVar28;
  operator_delete(puVar2);
  (**(code **)(*plVar3 + 8))(plVar3);
  (**(code **)(*plVar4 + 8))(plVar4);
  local_5c = geo::Shape::live_count;
  pvVar5 = operator_new__(0x20);
  puVar2 = operator_new__(0x20);
  if (iVar24 < -4) {
    *puVar2 = 0;
    puVar2[1] = 0x200000000;
    puVar2[2] = 0x400000000;
    puVar2[3] = 0x600000000;
    iVar28 = 0;
    uVar23 = 0;
    local_48 = 0;
  }
  else {
    uVar21 = 0;
    uVar27 = 0;
    if (iVar24 + 4 < 1) {
LAB_1400013f7:
      uVar23 = 8;
      if (uVar27 != 8) {
        uVar23 = uVar27 + 1;
        *(uint *)((longlong)pvVar5 + (longlong)(int)uVar27 * 4) = uVar21 * 3;
      }
    }
    else {
      uVar21 = 0;
      iVar28 = 3;
      uVar23 = 0;
      do {
        uVar27 = 8;
        iVar14 = 8;
        if (uVar23 != 8) {
          iVar14 = uVar23 + 1;
          *(int *)((longlong)pvVar5 + (longlong)(int)uVar23 * 4) = iVar28 + -3;
        }
        if (iVar14 != 8) {
          uVar27 = iVar14 + 1;
          *(int *)((longlong)pvVar5 + (longlong)iVar14 * 4) = iVar28;
        }
        uVar21 = uVar21 + 2;
        iVar28 = iVar28 + 6;
        uVar23 = uVar27;
      } while ((iVar24 + 5U & 0xfffffffe) != uVar21);
      uVar10 = local_58;
      if ((iVar24 + 5U & 1) != 0) goto LAB_1400013f7;
    }
    *puVar2 = 0;
    puVar2[1] = 0x200000000;
    puVar2[2] = 0x400000000;
    puVar2[3] = 0x600000000;
    if ((int)uVar23 < 1) {
      iVar28 = 0;
      local_48 = 0;
    }
    else {
      iVar28 = *(int *)((longlong)pvVar5 + (ulonglong)(uVar23 - 1) * 4);
      if (uVar23 - 1 != 0) {
        uVar23 = uVar23 - 2;
        iVar28 = iVar28 + *(int *)((longlong)pvVar5 + (ulonglong)uVar23 * 4);
        if (uVar23 != 0) {
          if (uVar23 < 8) {
            uVar8 = 0;
            local_48 = 0;
          }
          else {
            uVar8 = (ulonglong)(uVar23 & 0x7ffffff8);
            iVar14 = 0;
            iVar13 = 0;
            iVar16 = 0;
            iVar29 = 0;
            uVar20 = 0;
            iVar17 = 0;
            iVar25 = 0;
            iVar7 = 0;
            iVar11 = 0;
            do {
              piVar12 = (int *)((longlong)pvVar5 + uVar20 * 4);
              iVar17 = iVar17 + *piVar12;
              iVar25 = iVar25 + piVar12[1];
              iVar7 = iVar7 + piVar12[2];
              iVar11 = iVar11 + piVar12[3];
              piVar12 = (int *)((longlong)pvVar5 + uVar20 * 4 + 0x10);
              iVar14 = iVar14 + *piVar12;
              iVar13 = iVar13 + piVar12[1];
              iVar16 = iVar16 + piVar12[2];
              iVar29 = iVar29 + piVar12[3];
              uVar20 = uVar20 + 8;
            } while (uVar8 != uVar20);
            local_48 = iVar29 + iVar11 + iVar13 + iVar25 + iVar16 + iVar7 + iVar14 + iVar17;
            if ((uVar23 & 0x7ffffff8) == uVar23) goto LAB_1400014cf;
          }
          do {
            local_48 = local_48 + *(int *)((longlong)pvVar5 + uVar8 * 4);
            uVar8 = uVar8 + 1;
          } while (uVar23 != uVar8);
          goto LAB_1400014cf;
        }
      }
      local_48 = 0;
      uVar23 = 0;
    }
  }
LAB_1400014cf:
  iVar14 = (int)uVar10;
  iVar13 = iVar14 + 5;
  local_e0 = (ulonglong)uVar26;
  operator_delete__(puVar2);
  operator_delete__(pvVar5);
  if (iVar14 < -2) {
LAB_14000152e:
    local_b4 = 5;
  }
  else {
    uVar8 = (local_e8 & 0xffffffff) * (ulonglong)uVar26;
    uVar21 = (int)(uVar8 >> 1) * 3 + (iVar14 * 2 + 1) * uVar26 + iVar14 * 2 +
             ((uint)((int)uVar8 * iVar14) >> 1) * 0x55555556;
    local_b4 = 0x3c;
    if (uVar21 < 0x3c) {
      local_b4 = uVar21;
    }
    if ((int)uVar21 < 5) goto LAB_14000152e;
  }
  local_50 = local_50 * uVar6;
  local_4c = (iVar24 * iVar24 + uVar26) * 3;
  uVar26 = 0xfa;
  if ((uint)(iVar14 * 100) < 0xfa) {
    uVar26 = iVar14 * 100;
  }
  local_b0 = 0x32;
  if (0 < iVar14) {
    local_b0 = uVar26;
  }
  iVar24 = iVar13;
  if (iVar13 < iVar14) {
    iVar24 = iVar14;
  }
  iVar16 = 0;
  uVar10 = uVar10 & 0xffffffff;
  local_b8 = iVar13;
  do {
    iVar13 = guarded((int)uVar10);
    iVar16 = iVar16 + iVar13;
    uVar26 = (int)uVar10 + 1;
    uVar10 = (ulonglong)uVar26;
  } while (iVar24 + 1U != uVar26);
  iVar24 = guarded(iVar14 * 200 + 0x68);
  uVar9 = 0xffffffffffffffff;
  if (-1 < (int)uVar6) {
    uVar9 = (ulonglong)uVar6 * 4;
  }
  pvVar5 = operator_new__(uVar9);
  if ((int)uVar6 < 1) {
    iVar13 = 0;
  }
  else {
    uVar10 = (ulonglong)(uVar6 & 3);
    if (3 < uVar6) {
      uVar8 = 0;
      do {
        iVar13 = (int)uVar8;
        *(int *)((longlong)pvVar5 + uVar8 * 4) = iVar13 * iVar13;
        *(int *)((longlong)pvVar5 + uVar8 * 4 + 4) = (iVar13 + 1) * (iVar13 + 1);
        *(int *)((longlong)pvVar5 + uVar8 * 4 + 8) = (iVar13 + 2) * (iVar13 + 2);
        *(int *)((longlong)pvVar5 + uVar8 * 4 + 0xc) = (iVar13 + 3) * (iVar13 + 3);
        uVar8 = uVar8 + 4;
        if ((uVar6 & 0x7ffffffc) == uVar8) goto joined_r0x00014000165e;
      } while( true );
    }
    uVar8 = 0;
    do {
      *(int *)((longlong)pvVar5 + uVar8 * 4) = (int)uVar8 * (int)uVar8;
      uVar8 = uVar8 + 1;
      uVar10 = uVar10 - 1;
joined_r0x00014000165e:
    } while (uVar10 != 0);
    if (uVar6 < 8) {
      uVar10 = 0;
      iVar13 = 0;
    }
    else {
      uVar10 = (ulonglong)(uVar6 & 0x7ffffff8);
      iVar13 = 0;
      iVar29 = 0;
      iVar17 = 0;
      iVar25 = 0;
      uVar8 = 0;
      iVar7 = 0;
      iVar11 = 0;
      iVar15 = 0;
      iVar18 = 0;
      do {
        piVar12 = (int *)((longlong)pvVar5 + uVar8 * 4);
        iVar7 = iVar7 + *piVar12;
        iVar11 = iVar11 + piVar12[1];
        iVar15 = iVar15 + piVar12[2];
        iVar18 = iVar18 + piVar12[3];
        piVar12 = (int *)((longlong)pvVar5 + uVar8 * 4 + 0x10);
        iVar13 = iVar13 + *piVar12;
        iVar29 = iVar29 + piVar12[1];
        iVar17 = iVar17 + piVar12[2];
        iVar25 = iVar25 + piVar12[3];
        uVar8 = uVar8 + 8;
      } while (uVar10 != uVar8);
      iVar13 = iVar25 + iVar18 + iVar29 + iVar11 + iVar17 + iVar15 + iVar13 + iVar7;
      if ((uVar6 & 0x7ffffff8) == uVar6) goto LAB_1400016ed;
    }
    do {
      iVar13 = iVar13 + *(int *)((longlong)pvVar5 + uVar10 * 4);
      uVar10 = uVar10 + 1;
    } while (uVar6 != uVar10);
  }
LAB_1400016ed:
  operator_delete__(pvVar5);
  puVar2 = operator_new(0x28);
  puVar2[1] = "gadget";
  local_a8 = iVar14 * 7;
  *(int *)(puVar2 + 4) = local_a8;
  local_a4 = iVar14 * 2 + 5;
  *(int *)(puVar2 + 3) = local_a4;
  local_41 = 0 < iVar14;
  *puVar2 = &PTR__Widget_1400552c8;
  puVar2[2] = &PTR__ZThn16_N6WidgetD1Ev_1400552f8;
  *(undefined4 *)((longlong)puVar2 + 0x1c) = 0xffffffff;
  local_ac = iVar24;
  operator_delete(puVar2);
  local_d8 = (undefined1  [16])0x0;
  local_c8 = (int *)0x0;
  iVar24 = 0;
  if (-4 < iVar14) {
    if ((int)uVar6 < 1) {
      uVar6 = 0;
    }
    iVar24 = uVar6 + 1;
    iVar14 = 0;
    piVar12 = (int *)0x0;
    do {
      local_f0 = piVar12;
      local_bc = iVar14;
      local_88._0_8_ = &local_f0;
      local_88._8_8_ = &local_bc;
      local_88._16_8_ = local_d8;
      if (piVar12 < local_c8) {
        *piVar12 = iVar14;
        local_d8._8_8_ = piVar12 + 1;
      }
      else {
        std::__1::vector<int,std::__1::allocator<int>_>::emplace_back<int>::<lambda2>::operator()
                  ((<lambda2> *)&local_88.__padding1_917_);
        local_d8._8_8_ = local_f0;
      }
      iVar14 = iVar14 + 5;
      iVar24 = iVar24 + -1;
      piVar12 = (int *)local_d8._8_8_;
    } while (iVar24 != 0);
    iVar14 = (int)local_58;
    if (local_d8._8_8_ - local_d8._0_8_ == 0) {
      iVar24 = 0;
      if ((int *)local_d8._8_8_ == (int *)0x0) goto LAB_140001912;
    }
    else {
      uVar10 = (longlong)(local_d8._8_8_ - local_d8._0_8_) >> 2;
      if (7 < uVar10) {
        uVar8 = uVar10 & 0xfffffffffffffff8;
        iVar24 = 0;
        iVar29 = 0;
        iVar17 = 0;
        iVar25 = 0;
        uVar20 = 0;
        iVar7 = 0;
        iVar11 = 0;
        iVar15 = 0;
        iVar18 = 0;
        do {
          piVar12 = (int *)(local_d8._0_8_ + uVar20 * 4);
          iVar7 = iVar7 + *piVar12;
          iVar11 = iVar11 + piVar12[1];
          iVar15 = iVar15 + piVar12[2];
          iVar18 = iVar18 + piVar12[3];
          piVar12 = (int *)(local_d8._0_8_ + uVar20 * 4 + 0x10);
          iVar24 = iVar24 + *piVar12;
          iVar29 = iVar29 + piVar12[1];
          iVar17 = iVar17 + piVar12[2];
          iVar25 = iVar25 + piVar12[3];
          uVar20 = uVar20 + 8;
        } while (uVar8 != uVar20);
        iVar24 = iVar25 + iVar18 + iVar29 + iVar11 + iVar17 + iVar15 + iVar24 + iVar7;
        goto LAB_140001904;
      }
      uVar8 = 0;
      iVar24 = 0;
      do {
        iVar24 = iVar24 + *(int *)(local_d8._0_8_ + uVar8 * 4);
        uVar8 = uVar8 + 1;
LAB_140001904:
      } while (uVar10 != uVar8);
    }
    local_d8._8_8_ = local_d8._0_8_;
    operator_delete((void *)local_d8._0_8_);
  }
LAB_140001912:
  iVar29 = (int)local_e8;
  iVar25 = local_b8 + iVar14;
  iVar17 = uVar23 + local_48;
  local_4c = local_4c + local_50;
  if (((byte)local_a0.__padding1_917_ & 1) == 0) {
    local_a0._9_3_ = 0;
    local_a0._8_1_ = (byte)local_a0.__padding1_917_ >> 1;
  }
  iVar13 = iVar13 + local_ac;
  iVar16 = iVar16 + local_b4;
  iVar15 = local_5c + local_60;
  iVar22 = local_64 + local_68;
  iVar18 = local_6c + local_b0;
  iVar7 = (uint)local_41 * 2 + 0x441 + local_a4;
  iVar11 = (int)local_e0 + local_a8;
  iVar14 = iVar14 * 0x1f + local_4c;
  printf("%s total=%d live=%d\n");
  if (((byte)local_a0.__padding1_917_ & 1) != 0) {
    operator_delete((void *)local_a0._16_8_);
  }
  geo::Shape::live_count = geo::Shape::live_count + -2;
  return iVar28 + iVar17 + iVar14 + (iVar25 + iVar29 * 3) * iVar29 +
         iVar15 + iVar16 + iVar24 + iVar13 + local_a0._8_4_ + iVar11 + iVar7 + iVar18 + iVar22 &
         0x7f;
}


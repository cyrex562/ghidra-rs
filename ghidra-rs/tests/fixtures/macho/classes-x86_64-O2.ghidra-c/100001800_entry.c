
uint entry(ulong param_1)

{
  int iVar1;
  undefined8 *puVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  void *pvVar6;
  uint uVar7;
  uint uVar8;
  ulong uVar9;
  int *piVar10;
  int iVar11;
  uint uVar12;
  ulong uVar13;
  ulong uVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  char *pcVar18;
  ulong uVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int *local_d8;
  ulong local_d0;
  undefined1 local_c8 [16];
  int *local_b8;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  int local_98;
  int local_94;
  ulong local_90;
  string local_88;
  undefined2 uStack_87;
  undefined1 uStack_85;
  undefined4 uStack_84;
  uint local_80;
  char *local_78;
  ulong local_70;
  undefined8 local_68;
  int *local_60;
  char *local_58;
  int local_4c;
  ulong local_48;
  uint local_40;
  byte local_39;
  int local_38;
  int local_34;
  
  geo::Shape::live_count = geo::Shape::live_count + 2;
  local_88 = (string)0x4;
  uStack_87 = 0x3d6e;
  uStack_85 = 0;
  std::to_string((int)&local_68);
  piVar10 = (int *)((ulong)local_68 >> 1 & 0x7f);
  pcVar18 = (char *)((long)&local_68 + 1);
  if (((ulong)local_68 & 1) != 0) {
    piVar10 = local_60;
    pcVar18 = local_58;
  }
  std::string::append(&local_88,pcVar18,(ulong)piVar10);
  local_48 = param_1 & 0xffffffff;
  if (((ulong)local_68 & 1) != 0) {
    operator_delete(local_58,(ulong)local_68 & 0xfffffffffffffffe);
  }
  puVar2 = operator_new(0x18);
  uVar7 = (int)local_48 + 2;
  local_70 = (ulong)uVar7;
  *(undefined4 *)(puVar2 + 1) = 10;
  iVar15 = geo::Shape::live_count;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *puVar2 = &PTR__Rect_100023140;
  *(uint *)((long)puVar2 + 0xc) = uVar7;
  *(undefined4 *)(puVar2 + 2) = 3;
  plVar3 = operator_new(0x18);
  uVar7 = (int)local_48 + 1;
  local_d0 = (ulong)uVar7;
  *(undefined4 *)(plVar3 + 1) = 0xb;
  iVar16 = iVar15 + 2;
  geo::Shape::live_count = iVar16;
  *(uint *)((long)plVar3 + 0xc) = uVar7;
  *(uint *)(plVar3 + 2) = uVar7;
  *plVar3 = (long)&PTR__Square_100023228;
  *(uint *)((long)plVar3 + 0x14) = uVar7;
  plVar4 = operator_new(0x10);
  *(undefined4 *)(plVar4 + 1) = 0xc;
  iVar15 = iVar15 + 3;
  geo::Shape::live_count = iVar15;
  *plVar4 = (long)&PTR__Circle_1000231d8;
  *(int *)((long)plVar4 + 0xc) = (int)local_48;
  lVar5 = ___dynamic_cast(puVar2,PTR_typeinfo_100022010,PTR_typeinfo_100022020,0);
  if (lVar5 == 0) {
    lVar5 = ___dynamic_cast(puVar2,PTR_typeinfo_100022010,PTR_typeinfo_100022008,0);
    local_ac = 200;
    if (lVar5 == 0) {
      lVar5 = ___dynamic_cast(puVar2,PTR_typeinfo_100022010,PTR_typeinfo_100022018,0);
      local_ac = 300;
      if (lVar5 == 0) {
        local_ac = 0;
      }
    }
  }
  else {
    local_ac = *(int *)(lVar5 + 0x14) + 100;
  }
  lVar5 = ___dynamic_cast(plVar3,PTR_typeinfo_100022010,PTR_typeinfo_100022020,0);
  if (lVar5 == 0) {
    lVar5 = ___dynamic_cast(plVar3,PTR_typeinfo_100022010,PTR_typeinfo_100022008,0);
    local_a8 = 200;
    if (lVar5 == 0) {
      lVar5 = ___dynamic_cast(plVar3,PTR_typeinfo_100022010,PTR_typeinfo_100022018,0);
      local_a8 = 300;
      if (lVar5 == 0) {
        local_a8 = 0;
      }
    }
  }
  else {
    local_a8 = *(int *)(lVar5 + 0x14) + 100;
  }
  lVar5 = ___dynamic_cast(plVar4,PTR_typeinfo_100022010,PTR_typeinfo_100022020,0);
  if (lVar5 == 0) {
    lVar5 = ___dynamic_cast(plVar4,PTR_typeinfo_100022010,PTR_typeinfo_100022008,0);
    local_a4 = 200;
    if (lVar5 == 0) {
      lVar5 = ___dynamic_cast(plVar4,PTR_typeinfo_100022010,PTR_typeinfo_100022018,0);
      local_a4 = 300;
      if (lVar5 == 0) {
        local_a4 = 0;
      }
    }
  }
  else {
    local_a4 = *(int *)(lVar5 + 0x14) + 100;
  }
  geo::Shape::live_count = iVar16;
  operator_delete(puVar2,0x18);
  (**(code **)(*plVar3 + 8))(plVar3);
  (**(code **)(*plVar4 + 8))(plVar4);
  local_a0 = geo::Shape::live_count;
  pvVar6 = operator_new__(0x20);
  uVar9 = local_48;
  iVar1 = (int)local_48;
  iVar16 = (int)local_70;
  uVar7 = iVar1 + 3;
  iVar20 = iVar1 + 5;
  if (-5 < iVar1) {
    iVar11 = iVar1 + 4;
    uVar8 = 0;
    if (iVar11 < 1) {
      iVar11 = 0;
    }
    iVar17 = 0;
    do {
      if (uVar8 == 8) {
        uVar8 = 8;
        if (iVar11 == 0) goto LAB_100001b66;
      }
      else {
        local_40 = uVar8 + 1;
        *(int *)((long)pvVar6 + (long)(int)uVar8 * 4) = iVar17;
        if (iVar11 == 0) {
          if ((int)uVar8 < 0) {
            local_34 = 0;
          }
          else {
            local_34 = *(int *)((long)pvVar6 + (ulong)uVar8 * 4);
            local_40 = 0;
            if (uVar8 != 0) {
              uVar8 = uVar8 - 1;
              uVar13 = (ulong)uVar8;
              local_34 = local_34 + *(int *)((long)pvVar6 + uVar13 * 4);
              local_38 = 0;
              if (uVar8 != 0) goto LAB_100001b79;
              goto LAB_100001c56;
            }
          }
          local_38 = 0;
          goto LAB_100001c56;
        }
        uVar8 = local_40;
      }
      iVar11 = iVar11 + -1;
      iVar17 = iVar17 + 3;
    } while( true );
  }
  operator_delete__(pvVar6);
  local_90 = 5;
  local_38 = 0;
  local_40 = 0;
  local_34 = 0;
LAB_100001cc3:
  iVar11 = local_34;
  local_9c = (iVar16 + iVar1) * uVar7;
  local_98 = (iVar1 * iVar1 + iVar16) * 3;
  uVar13 = 0xfa;
  if ((ulong)((long)iVar1 * 100) < 0xfa) {
    uVar13 = (long)iVar1 * 100;
  }
  local_94 = 0x32;
  if (0 < iVar1) {
    local_94 = (int)uVar13;
  }
  local_70 = CONCAT44(local_70._4_4_,iVar20);
  if (iVar20 < iVar1) {
    iVar20 = iVar1;
  }
  iVar16 = 0;
  uVar9 = uVar9 & 0xffffffff;
  do {
    iVar1 = guarded((int)uVar9);
    iVar16 = iVar16 + iVar1;
    uVar8 = (int)uVar9 + 1;
    uVar9 = (ulong)uVar8;
  } while (iVar20 + 1U != uVar8);
  local_34 = iVar11;
  local_4c = guarded((int)local_48 * 200 + 0x68);
  uVar9 = 0xffffffffffffffff;
  if (-1 < (int)uVar7) {
    uVar9 = (ulong)uVar7 * 4;
  }
  pvVar6 = operator_new__(uVar9);
  iVar20 = local_34;
  iVar1 = 0;
  iVar11 = 0;
  if (0 < (int)uVar7) {
    uVar9 = (ulong)(uVar7 & 3);
    if (3 < uVar7) {
      uVar13 = 0;
      do {
        iVar11 = (int)uVar13;
        *(int *)((long)pvVar6 + uVar13 * 4) = iVar11 * iVar11;
        *(int *)((long)pvVar6 + uVar13 * 4 + 4) = (iVar11 + 1) * (iVar11 + 1);
        *(int *)((long)pvVar6 + uVar13 * 4 + 8) = (iVar11 + 2) * (iVar11 + 2);
        *(int *)((long)pvVar6 + uVar13 * 4 + 0xc) = (iVar11 + 3) * (iVar11 + 3);
        uVar13 = uVar13 + 4;
        if ((uVar7 & 0x7ffffffc) == uVar13) goto joined_r0x000100001e02;
      } while( true );
    }
    uVar13 = 0;
    do {
      *(int *)((long)pvVar6 + uVar13 * 4) = (int)uVar13 * (int)uVar13;
      uVar13 = uVar13 + 1;
      uVar9 = uVar9 - 1;
joined_r0x000100001e02:
    } while (uVar9 != 0);
    if (uVar7 < 8) {
      uVar9 = 0;
      iVar11 = 0;
    }
    else {
      uVar9 = (ulong)(uVar7 & 0x7ffffff8);
      iVar11 = 0;
      iVar17 = 0;
      iVar21 = 0;
      iVar22 = 0;
      uVar13 = 0;
      iVar23 = 0;
      iVar24 = 0;
      iVar25 = 0;
      iVar26 = 0;
      do {
        piVar10 = (int *)((long)pvVar6 + uVar13 * 4);
        iVar23 = iVar23 + *piVar10;
        iVar24 = iVar24 + piVar10[1];
        iVar25 = iVar25 + piVar10[2];
        iVar26 = iVar26 + piVar10[3];
        piVar10 = (int *)((long)pvVar6 + uVar13 * 4 + 0x10);
        iVar11 = iVar11 + *piVar10;
        iVar17 = iVar17 + piVar10[1];
        iVar21 = iVar21 + piVar10[2];
        iVar22 = iVar22 + piVar10[3];
        uVar13 = uVar13 + 8;
      } while (uVar9 != uVar13);
      iVar11 = iVar22 + iVar26 + iVar17 + iVar24 + iVar21 + iVar25 + iVar11 + iVar23;
      if ((uVar7 & 0x7ffffff8) == uVar7) goto LAB_100001e8c;
    }
    do {
      iVar11 = iVar11 + *(int *)((long)pvVar6 + uVar9 * 4);
      uVar9 = uVar9 + 1;
    } while (uVar7 != uVar9);
  }
LAB_100001e8c:
  operator_delete__(pvVar6);
  local_39 = 0 < (int)local_48;
  local_c8 = (undefined1  [16])0x0;
  local_b8 = (int *)0x0;
  if (-4 < (int)local_48) {
    if ((int)uVar7 < 1) {
      uVar7 = 0;
    }
    iVar1 = uVar7 + 1;
    iVar17 = 0;
    piVar10 = (int *)0x0;
    do {
      local_68 = &local_d8;
      local_60 = &local_b0;
      local_d8 = piVar10;
      local_b0 = iVar17;
      local_58 = local_c8;
      if (piVar10 < local_b8) {
        *piVar10 = iVar17;
        local_c8._8_8_ = piVar10 + 1;
      }
      else {
        std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
                  ((_lambda___2_ *)&local_68);
        local_c8._8_8_ = local_d8;
      }
      iVar20 = local_34;
      iVar17 = iVar17 + 5;
      iVar1 = iVar1 + -1;
      piVar10 = (int *)local_c8._8_8_;
    } while (iVar1 != 0);
    if (local_c8._8_8_ - local_c8._0_8_ == 0) {
      iVar1 = 0;
      if ((int *)local_c8._8_8_ == (int *)0x0) goto LAB_10000207d;
    }
    else {
      uVar9 = (long)(local_c8._8_8_ - local_c8._0_8_) >> 2;
      if (7 < uVar9) {
        uVar13 = uVar9 & 0xfffffffffffffff8;
        iVar1 = 0;
        iVar17 = 0;
        iVar21 = 0;
        iVar22 = 0;
        uVar14 = 0;
        iVar23 = 0;
        iVar24 = 0;
        iVar25 = 0;
        iVar26 = 0;
        do {
          piVar10 = (int *)(local_c8._0_8_ + uVar14 * 4);
          iVar23 = iVar23 + *piVar10;
          iVar24 = iVar24 + piVar10[1];
          iVar25 = iVar25 + piVar10[2];
          iVar26 = iVar26 + piVar10[3];
          piVar10 = (int *)(local_c8._0_8_ + uVar14 * 4 + 0x10);
          iVar1 = iVar1 + *piVar10;
          iVar17 = iVar17 + piVar10[1];
          iVar21 = iVar21 + piVar10[2];
          iVar22 = iVar22 + piVar10[3];
          uVar14 = uVar14 + 8;
        } while (uVar13 != uVar14);
        iVar1 = iVar22 + iVar26 + iVar17 + iVar24 + iVar21 + iVar25 + iVar1 + iVar23;
        goto LAB_100002062;
      }
      uVar13 = 0;
      iVar1 = 0;
      do {
        iVar1 = iVar1 + *(int *)(local_c8._0_8_ + uVar13 * 4);
        uVar13 = uVar13 + 1;
LAB_100002062:
      } while (uVar9 != uVar13);
    }
    local_c8._8_8_ = local_c8._0_8_;
    operator_delete((void *)local_c8._0_8_,(long)local_b8 - local_c8._0_8_);
  }
LAB_10000207d:
  pcVar18 = (char *)&uStack_87;
  uVar7 = (uint)((byte)local_88 >> 1);
  if (((byte)local_88 & 1) != 0) {
    pcVar18 = local_78;
    uVar7 = local_80;
  }
  uVar7 = (int)local_90 + local_98 +
          ((int)local_70 + (int)local_48 + (int)local_d0 * 3) * (int)local_d0 +
          iVar20 + local_40 + local_38 +
          local_a0 + local_a4 + local_4c + iVar16 + local_9c + iVar1 + iVar11 + uVar7 + 0x448 +
          (uint)local_39 * 2 + (int)local_48 * 0x29 + iVar15 + local_94 + local_a8 + local_ac;
  _printf("%s total=%d live=%d\n",pcVar18,uVar7,geo::Shape::live_count);
  if (((byte)local_88 & 1) != 0) {
    operator_delete(local_78,CONCAT44(uStack_84,CONCAT13(uStack_85,CONCAT21(uStack_87,local_88))) &
                             0xfffffffffffffffe);
  }
  geo::Shape::live_count = geo::Shape::live_count + -2;
  return uVar7 & 0x7f;
LAB_100001b66:
  local_34 = *(int *)((long)pvVar6 + 0x18) + *(int *)((long)pvVar6 + 0x1c);
  uVar8 = 6;
  uVar13 = 6;
LAB_100001b79:
  uVar12 = (uint)uVar13;
  if (uVar12 < 8) {
    uVar14 = 0;
    local_38 = 0;
LAB_100001c30:
    do {
      local_38 = local_38 + *(int *)((long)pvVar6 + uVar14 * 4);
      uVar14 = uVar14 + 1;
    } while (uVar13 != uVar14);
  }
  else {
    uVar14 = (ulong)(uVar12 & 0x7ffffff8);
    iVar11 = 0;
    iVar17 = 0;
    iVar21 = 0;
    iVar22 = 0;
    uVar19 = 0;
    iVar23 = 0;
    iVar24 = 0;
    iVar25 = 0;
    iVar26 = 0;
    do {
      piVar10 = (int *)((long)pvVar6 + uVar19);
      iVar23 = iVar23 + *piVar10;
      iVar24 = iVar24 + piVar10[1];
      iVar25 = iVar25 + piVar10[2];
      iVar26 = iVar26 + piVar10[3];
      piVar10 = (int *)((long)pvVar6 + uVar19 + 0x10);
      iVar11 = iVar11 + *piVar10;
      iVar17 = iVar17 + piVar10[1];
      iVar21 = iVar21 + piVar10[2];
      iVar22 = iVar22 + piVar10[3];
      uVar19 = uVar19 + 0x20;
    } while ((uVar13 * 4 & 0xffffffffffffffe0) != uVar19);
    local_38 = iVar22 + iVar26 + iVar17 + iVar24 + iVar21 + iVar25 + iVar11 + iVar23;
    if (uVar12 != (uVar12 & 0x7ffffff8)) goto LAB_100001c30;
  }
  local_40 = uVar8;
LAB_100001c56:
  operator_delete__(pvVar6);
  if (iVar1 < -2) {
    local_90 = 5;
  }
  else {
    uVar13 = (local_d0 & 0xffffffff) * (local_70 & 0xffffffff);
    uVar12 = (int)(uVar13 >> 1) * 3 + (iVar1 * 2 + 1) * (int)local_70 + iVar1 * 2 +
             ((uint)((int)uVar13 * iVar1) >> 1) * 0x55555556;
    uVar8 = 5;
    if (5 < (int)uVar12) {
      uVar8 = uVar12;
    }
    local_90 = 0x3c;
    if ((int)uVar8 < 0x3c) {
      local_90 = (ulong)uVar8;
    }
  }
  goto LAB_100001cc3;
}


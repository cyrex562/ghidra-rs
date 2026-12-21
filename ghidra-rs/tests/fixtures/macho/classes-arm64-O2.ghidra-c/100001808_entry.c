
/* WARNING: Removing unreachable block (ram,0x000100001884) */

uint entry(int param_1)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  int *****pppppiVar5;
  char *param1;
  int iVar6;
  int iVar7;
  long *plVar8;
  long *plVar9;
  long *plVar10;
  long lVar11;
  size_t sVar12;
  void *pvVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int *piVar17;
  uint uVar18;
  ulong uVar19;
  ulong uVar20;
  ulong uVar21;
  undefined8 *puVar22;
  int ****ppppiVar23;
  uint uVar24;
  ulong uVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  int iVar32;
  int iVar33;
  int iVar34;
  int iVar35;
  int iVar36;
  int iVar37;
  int iVar38;
  int iVar39;
  int iVar40;
  int iVar41;
  int iVar42;
  int iVar43;
  int iVar44;
  int iVar45;
  int iVar46;
  int local_e4;
  undefined2 local_c0;
  undefined1 uStack_be;
  undefined5 uStack_bd;
  uint local_b8;
  undefined7 local_b0;
  byte bStack_a9;
  int local_a4;
  int ****local_a0;
  int ****local_98;
  int ****local_90;
  int *****local_88;
  int *piStack_80;
  undefined8 local_78;
  int ****local_70 [2];
  
  geo::Shape::live_count = geo::Shape::live_count + 2;
  bStack_a9 = 2;
  local_c0 = 0x3d6e;
  uStack_be = 0;
  std::to_string(param_1);
  pppppiVar5 = local_88;
  if (-1 < (long)local_78._7_1_) {
    pppppiVar5 = (int *****)&local_88;
  }
  piVar17 = piStack_80;
  if (-1 < (long)local_78) {
    piVar17 = (int *)(long)local_78._7_1_;
  }
  std::string::append((string *)&local_c0,(char *)pppppiVar5,(ulong)piVar17);
  plVar8 = operator_new(0x18);
  iVar3 = geo::Shape::live_count;
  uVar1 = param_1 + 2;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *plVar8 = (long)(PTR_vtable_100028008 + 0x10);
  *(undefined4 *)(plVar8 + 1) = 10;
  *(uint *)((long)plVar8 + 0xc) = uVar1;
  *(undefined4 *)(plVar8 + 2) = 3;
  plVar9 = operator_new(0x18);
  iVar14 = param_1 + 1;
  iVar2 = iVar3 + 2;
  geo::Shape::live_count = iVar2;
  *(undefined4 *)(plVar9 + 1) = 0xb;
  *(int *)((long)plVar9 + 0xc) = iVar14;
  *plVar9 = (long)(PTR_vtable_100028020 + 0x10);
  *(int *)(plVar9 + 2) = iVar14;
  *(int *)((long)plVar9 + 0x14) = iVar14;
  plVar10 = operator_new(0x10);
  iVar3 = iVar3 + 3;
  geo::Shape::live_count = iVar3;
  *plVar10 = (long)(PTR_vtable_100028018 + 0x10);
  *(undefined4 *)(plVar10 + 1) = 0xc;
  *(int *)((long)plVar10 + 0xc) = param_1;
  lVar11 = ___dynamic_cast(plVar8,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
  if (lVar11 == 0) {
    lVar11 = ___dynamic_cast(plVar8,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
    if (lVar11 == 0) {
      lVar11 = ___dynamic_cast(plVar8,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
      iVar14 = 0;
      if (lVar11 != 0) {
        iVar14 = 300;
      }
    }
    else {
      iVar14 = 200;
    }
  }
  else {
    iVar14 = *(int *)(lVar11 + 0x14) + 100;
  }
  lVar11 = ___dynamic_cast(plVar9,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
  if (lVar11 == 0) {
    lVar11 = ___dynamic_cast(plVar9,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
    if (lVar11 == 0) {
      lVar11 = ___dynamic_cast(plVar9,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
      iVar15 = 0;
      if (lVar11 != 0) {
        iVar15 = 300;
      }
    }
    else {
      iVar15 = 200;
    }
  }
  else {
    iVar15 = *(int *)(lVar11 + 0x14) + 100;
  }
  lVar11 = ___dynamic_cast(plVar10,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
  if (lVar11 == 0) {
    lVar11 = ___dynamic_cast(plVar10,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
    if (lVar11 == 0) {
      lVar11 = ___dynamic_cast(plVar10,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
      iVar16 = 0;
      if (lVar11 != 0) {
        iVar16 = 300;
      }
    }
    else {
      iVar16 = 200;
    }
  }
  else {
    iVar16 = *(int *)(lVar11 + 0x14) + 100;
  }
  sVar12 = _strlen("N3geo6SquareE");
  geo::Shape::live_count = iVar2;
  operator_delete(plVar8,0x18);
  (**(code **)(*plVar9 + 8))(plVar9);
  (**(code **)(*plVar10 + 8))(plVar10);
  iVar2 = geo::Shape::live_count;
  pvVar13 = operator_new__(0x20);
  uVar4 = param_1 + 3;
  uVar25 = (ulong)uVar4;
  if (-5 < param_1) {
    iVar26 = 0;
    uVar21 = 0;
    uVar18 = param_1 + 4U & ((int)(param_1 + 4U) >> 0x1f ^ 0xffffffffU);
    do {
      iVar29 = (int)uVar21;
      if (iVar29 == 8) {
        if (uVar18 == 0) {
          local_e4 = *(int *)((long)pvVar13 + 0x18) + *(int *)((long)pvVar13 + 0x1c);
          uVar21 = 6;
          uVar24 = 6;
          goto LAB_100001ba4;
        }
        uVar19 = 8;
      }
      else {
        uVar24 = iVar29 + 1;
        *(int *)((long)pvVar13 + (long)iVar29 * 4) = iVar26;
        uVar19 = (ulong)uVar24;
        if (uVar18 == 0) goto LAB_100001b78;
      }
      uVar21 = uVar19;
      uVar18 = uVar18 - 1;
      iVar26 = iVar26 + 3;
    } while( true );
  }
  operator_delete__(pvVar13);
  iVar26 = 0;
  uVar24 = 0;
  local_e4 = 0;
LAB_100001d04:
  iVar29 = 5;
LAB_100001d08:
  iVar31 = 0;
  uVar21 = (long)param_1 * 100;
  if (0xf9 < uVar21) {
    uVar21 = 0xfa;
  }
  iVar33 = 0x32;
  if (0 < param_1) {
    iVar33 = (int)uVar21;
  }
  iVar7 = param_1;
  if (param_1 <= param_1 + 5) {
    iVar7 = param_1 + 5;
  }
  iVar27 = param_1;
  do {
    iVar6 = guarded(iVar27);
    iVar31 = iVar6 + iVar31;
    iVar27 = iVar27 + 1;
  } while (iVar7 + 1 != iVar27);
  iVar7 = guarded(param_1 * 200 + 0x68);
  uVar21 = uVar25 << 2;
  if ((int)uVar4 < 0) {
    uVar21 = 0xffffffffffffffff;
  }
  pvVar13 = operator_new__(uVar21);
  if ((int)uVar4 < 1) {
    iVar27 = 0;
  }
  else {
    if (3 < uVar4) {
      uVar21 = 0;
      uVar19 = uVar25 & 0x7ffffffc;
      piVar17 = (int *)((long)pvVar13 + 8);
      do {
        iVar27 = (int)uVar21;
        piVar17[-2] = iVar27 * iVar27;
        piVar17[-1] = (iVar27 + 1) * (iVar27 + 1);
        *piVar17 = (iVar27 + 2) * (iVar27 + 2);
        piVar17[1] = (iVar27 + 3) * (iVar27 + 3);
        uVar21 = uVar21 + 4;
        piVar17 = piVar17 + 4;
        if (uVar19 == uVar21) goto joined_r0x000100001e24;
      } while( true );
    }
    uVar19 = 0;
    do {
      *(int *)((long)pvVar13 + uVar19 * 4) = (int)uVar19 * (int)uVar19;
      uVar19 = uVar19 + 1;
joined_r0x000100001e24:
    } while (uVar19 != uVar25);
    if (uVar4 < 4) {
      uVar19 = 0;
      iVar27 = 0;
    }
    else {
      if (uVar4 < 0x10) {
        iVar27 = 0;
        uVar21 = 0;
      }
      else {
        uVar19 = uVar25 & 0x7ffffff0;
        iVar27 = 0;
        iVar6 = 0;
        iVar28 = 0;
        iVar30 = 0;
        uVar21 = uVar25 & 0x7ffffff0;
        iVar32 = 0;
        iVar34 = 0;
        iVar35 = 0;
        iVar36 = 0;
        iVar37 = 0;
        iVar38 = 0;
        iVar39 = 0;
        iVar40 = 0;
        iVar41 = 0;
        iVar42 = 0;
        iVar43 = 0;
        iVar44 = 0;
        puVar22 = (undefined8 *)((long)pvVar13 + 0x20);
        do {
          iVar27 = (int)puVar22[-4] + iVar27;
          iVar6 = (int)((ulong)puVar22[-4] >> 0x20) + iVar6;
          iVar28 = (int)puVar22[-3] + iVar28;
          iVar30 = (int)((ulong)puVar22[-3] >> 0x20) + iVar30;
          iVar32 = (int)puVar22[-2] + iVar32;
          iVar34 = (int)((ulong)puVar22[-2] >> 0x20) + iVar34;
          iVar35 = (int)puVar22[-1] + iVar35;
          iVar36 = (int)((ulong)puVar22[-1] >> 0x20) + iVar36;
          iVar37 = (int)*puVar22 + iVar37;
          iVar38 = (int)((ulong)*puVar22 >> 0x20) + iVar38;
          iVar39 = (int)puVar22[1] + iVar39;
          iVar40 = (int)((ulong)puVar22[1] >> 0x20) + iVar40;
          iVar41 = (int)puVar22[2] + iVar41;
          iVar42 = (int)((ulong)puVar22[2] >> 0x20) + iVar42;
          iVar43 = (int)puVar22[3] + iVar43;
          iVar44 = (int)((ulong)puVar22[3] >> 0x20) + iVar44;
          uVar21 = uVar21 - 0x10;
          puVar22 = puVar22 + 8;
        } while (uVar21 != 0);
        iVar27 = iVar41 + iVar37 + iVar32 + iVar27 + iVar42 + iVar38 + iVar34 + iVar6 +
                 iVar43 + iVar39 + iVar35 + iVar28 + iVar44 + iVar40 + iVar36 + iVar30;
        if (uVar19 == uVar25) goto LAB_100001f14;
        uVar21 = uVar19;
        if ((uVar4 & 0xc) == 0) goto LAB_100001efc;
      }
      uVar19 = uVar25 & 0x7ffffffc;
      iVar28 = 0;
      iVar30 = 0;
      iVar6 = 0;
      lVar11 = uVar21 - uVar19;
      puVar22 = (undefined8 *)((long)pvVar13 + uVar21 * 4);
      do {
        iVar27 = (int)*puVar22 + iVar27;
        iVar6 = (int)((ulong)*puVar22 >> 0x20) + iVar6;
        iVar28 = (int)puVar22[1] + iVar28;
        iVar30 = (int)((ulong)puVar22[1] >> 0x20) + iVar30;
        lVar11 = lVar11 + 4;
        puVar22 = puVar22 + 2;
      } while (lVar11 != 0);
      iVar27 = iVar27 + iVar6 + iVar28 + iVar30;
      if (uVar19 == uVar25) goto LAB_100001f14;
    }
LAB_100001efc:
    lVar11 = uVar25 - uVar19;
    piVar17 = (int *)((long)pvVar13 + uVar19 * 4);
    do {
      iVar27 = *piVar17 + iVar27;
      lVar11 = lVar11 + -1;
      piVar17 = piVar17 + 1;
    } while (lVar11 != 0);
  }
LAB_100001f14:
  operator_delete__(pvVar13);
  iVar6 = 6;
  if (param_1 < 1) {
    iVar6 = 4;
  }
  local_a0 = (int ****)0x0;
  local_98 = (int ****)0x0;
  local_90 = (int ****)0x0;
  if (param_1 < -3) {
    iVar28 = 0;
    goto LAB_1000020b8;
  }
  iVar30 = 0;
  iVar28 = (uVar4 & ((int)uVar4 >> 0x1f ^ 0xffffffffU)) + 1;
  do {
    local_a4 = iVar30;
    local_88 = local_70;
    piStack_80 = &local_a4;
    local_78 = (int ****)&local_a0;
    local_70[0] = local_98;
    if (local_98 < local_90) {
      *(int *)local_98 = iVar30;
      local_98 = (int ****)((long)local_98 + 4);
    }
    else {
      std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
                ((_lambda___2_ *)&local_88);
      local_98 = local_70[0];
    }
    iVar30 = iVar30 + 5;
    iVar28 = iVar28 + -1;
  } while (iVar28 != 0);
  uVar25 = (long)local_98 - (long)local_a0;
  if (uVar25 == 0) {
    iVar28 = 0;
    if (local_98 == (int ****)0x0) {
      local_98 = (int ****)0x0;
      goto LAB_1000020b8;
    }
  }
  else {
    uVar21 = (long)uVar25 >> 2;
    if (uVar21 < 4) {
      uVar20 = 0;
      iVar28 = 0;
    }
    else {
      if (uVar21 < 0x10) {
        iVar28 = 0;
        uVar19 = 0;
      }
      else {
        uVar20 = uVar21 & 0xfffffffffffffff0;
        iVar28 = 0;
        iVar30 = 0;
        iVar32 = 0;
        iVar34 = 0;
        uVar19 = uVar21 & 0xfffffffffffffff0;
        iVar35 = 0;
        iVar36 = 0;
        iVar37 = 0;
        iVar38 = 0;
        iVar39 = 0;
        iVar40 = 0;
        iVar41 = 0;
        iVar42 = 0;
        iVar43 = 0;
        iVar44 = 0;
        iVar45 = 0;
        iVar46 = 0;
        ppppiVar23 = local_a0 + 4;
        do {
          iVar28 = (int)ppppiVar23[-4] + iVar28;
          iVar30 = (int)((ulong)ppppiVar23[-4] >> 0x20) + iVar30;
          iVar32 = (int)ppppiVar23[-3] + iVar32;
          iVar34 = (int)((ulong)ppppiVar23[-3] >> 0x20) + iVar34;
          iVar35 = (int)ppppiVar23[-2] + iVar35;
          iVar36 = (int)((ulong)ppppiVar23[-2] >> 0x20) + iVar36;
          iVar37 = (int)ppppiVar23[-1] + iVar37;
          iVar38 = (int)((ulong)ppppiVar23[-1] >> 0x20) + iVar38;
          iVar39 = (int)*ppppiVar23 + iVar39;
          iVar40 = (int)((ulong)*ppppiVar23 >> 0x20) + iVar40;
          iVar41 = (int)ppppiVar23[1] + iVar41;
          iVar42 = (int)((ulong)ppppiVar23[1] >> 0x20) + iVar42;
          iVar43 = (int)ppppiVar23[2] + iVar43;
          iVar44 = (int)((ulong)ppppiVar23[2] >> 0x20) + iVar44;
          iVar45 = (int)ppppiVar23[3] + iVar45;
          iVar46 = (int)((ulong)ppppiVar23[3] >> 0x20) + iVar46;
          uVar19 = uVar19 - 0x10;
          ppppiVar23 = ppppiVar23 + 8;
        } while (uVar19 != 0);
        iVar28 = iVar43 + iVar39 + iVar35 + iVar28 + iVar44 + iVar40 + iVar36 + iVar30 +
                 iVar45 + iVar41 + iVar37 + iVar32 + iVar46 + iVar42 + iVar38 + iVar34;
        if (uVar21 == uVar20) goto LAB_1000020a8;
        uVar19 = uVar20;
        if ((uVar25 & 0x30) == 0) goto LAB_100002090;
      }
      uVar20 = uVar21 & 0xfffffffffffffffc;
      iVar32 = 0;
      iVar34 = 0;
      iVar30 = 0;
      lVar11 = uVar19 - uVar20;
      piVar17 = (int *)((long)local_a0 + uVar19 * 4);
      do {
        iVar28 = (int)*(undefined8 *)piVar17 + iVar28;
        iVar30 = (int)((ulong)*(undefined8 *)piVar17 >> 0x20) + iVar30;
        iVar32 = (int)*(undefined8 *)(piVar17 + 2) + iVar32;
        iVar34 = (int)((ulong)*(undefined8 *)(piVar17 + 2) >> 0x20) + iVar34;
        lVar11 = lVar11 + 4;
        piVar17 = piVar17 + 4;
      } while (lVar11 != 0);
      iVar28 = iVar28 + iVar30 + iVar32 + iVar34;
      if (uVar21 == uVar20) goto LAB_1000020a8;
    }
LAB_100002090:
    lVar11 = uVar21 - uVar20;
    piVar17 = (int *)((long)local_a0 + uVar20 * 4);
    do {
      iVar28 = *piVar17 + iVar28;
      lVar11 = lVar11 + -1;
      piVar17 = piVar17 + 1;
    } while (lVar11 != 0);
  }
LAB_1000020a8:
  local_98 = local_a0;
  operator_delete(local_a0,(long)local_90 - (long)local_a0);
LAB_1000020b8:
  if (-1 < (char)bStack_a9) {
    local_b8 = (uint)bStack_a9;
  }
  uVar1 = local_e4 + uVar24 + iVar26 +
          iVar29 + param_1 * 0x29 +
          (uVar1 + param_1 * param_1) * 3 + (param_1 * 2 + 5 + (param_1 + 1) * 3) * (param_1 + 1) +
          (uVar1 + param_1) * uVar4 + iVar28 + iVar27 + local_b8 +
          iVar7 + iVar31 + iVar2 + (int)sVar12 + iVar16 + iVar15 + iVar14 + iVar3 + iVar33 + iVar6 +
          0x437;
  param1 = (char *)CONCAT53(uStack_bd,CONCAT12(uStack_be,local_c0));
  if (-1 < (char)bStack_a9) {
    param1 = (char *)&local_c0;
  }
  _printf("%s total=%d live=%d\n",param1,uVar1,geo::Shape::live_count);
  if ((char)bStack_a9 < '\0') {
    operator_delete((void *)CONCAT53(uStack_bd,CONCAT12(uStack_be,local_c0)),
                    CONCAT17(bStack_a9,local_b0) & 0x7fffffffffffffff);
  }
  geo::Shape::live_count = geo::Shape::live_count + -2;
  return uVar1 & 0x7f;
LAB_100001b78:
  if (iVar29 < 0) {
    local_e4 = 0;
LAB_100001ca4:
    iVar26 = 0;
  }
  else {
    local_e4 = *(int *)((long)pvVar13 + uVar21 * 4);
    if (iVar29 == 0) {
LAB_100001ca0:
      uVar24 = 0;
      goto LAB_100001ca4;
    }
    uVar24 = iVar29 - 1;
    uVar21 = (ulong)uVar24;
    local_e4 = *(int *)((long)pvVar13 + uVar21 * 4) + local_e4;
    if (uVar24 == 0) goto LAB_100001ca0;
    if (uVar21 < 4) {
      uVar19 = 0;
      iVar26 = 0;
LAB_100001c80:
      lVar11 = uVar21 - uVar19;
      piVar17 = (int *)((long)pvVar13 + uVar19 * 4);
      do {
        iVar26 = *piVar17 + iVar26;
        lVar11 = lVar11 + -1;
        piVar17 = piVar17 + 1;
      } while (lVar11 != 0);
    }
    else {
LAB_100001ba4:
      if (uVar21 < 0x10) {
        iVar26 = 0;
        uVar20 = 0;
LAB_100001c48:
        uVar19 = uVar21 & 0x7ffffffc;
        iVar31 = 0;
        iVar33 = 0;
        iVar29 = 0;
        lVar11 = uVar20 - uVar19;
        puVar22 = (undefined8 *)((long)pvVar13 + uVar20 * 4);
        do {
          iVar26 = (int)*puVar22 + iVar26;
          iVar29 = (int)((ulong)*puVar22 >> 0x20) + iVar29;
          iVar31 = (int)puVar22[1] + iVar31;
          iVar33 = (int)((ulong)puVar22[1] >> 0x20) + iVar33;
          lVar11 = lVar11 + 4;
          puVar22 = puVar22 + 2;
        } while (lVar11 != 0);
        iVar26 = iVar26 + iVar29 + iVar31 + iVar33;
        if (uVar21 != uVar19) goto LAB_100001c80;
      }
      else {
        uVar19 = uVar21 & 0x7ffffff0;
        iVar26 = 0;
        iVar29 = 0;
        iVar31 = 0;
        iVar33 = 0;
        uVar20 = uVar21 & 0x7ffffff0;
        iVar7 = 0;
        iVar27 = 0;
        iVar6 = 0;
        iVar28 = 0;
        iVar30 = 0;
        iVar32 = 0;
        iVar34 = 0;
        iVar35 = 0;
        iVar36 = 0;
        iVar37 = 0;
        iVar38 = 0;
        iVar39 = 0;
        puVar22 = (undefined8 *)((long)pvVar13 + 0x20);
        do {
          iVar26 = (int)puVar22[-4] + iVar26;
          iVar29 = (int)((ulong)puVar22[-4] >> 0x20) + iVar29;
          iVar31 = (int)puVar22[-3] + iVar31;
          iVar33 = (int)((ulong)puVar22[-3] >> 0x20) + iVar33;
          iVar7 = (int)puVar22[-2] + iVar7;
          iVar27 = (int)((ulong)puVar22[-2] >> 0x20) + iVar27;
          iVar6 = (int)puVar22[-1] + iVar6;
          iVar28 = (int)((ulong)puVar22[-1] >> 0x20) + iVar28;
          iVar30 = (int)*puVar22 + iVar30;
          iVar32 = (int)((ulong)*puVar22 >> 0x20) + iVar32;
          iVar34 = (int)puVar22[1] + iVar34;
          iVar35 = (int)((ulong)puVar22[1] >> 0x20) + iVar35;
          iVar36 = (int)puVar22[2] + iVar36;
          iVar37 = (int)((ulong)puVar22[2] >> 0x20) + iVar37;
          iVar38 = (int)puVar22[3] + iVar38;
          iVar39 = (int)((ulong)puVar22[3] >> 0x20) + iVar39;
          uVar20 = uVar20 - 0x10;
          puVar22 = puVar22 + 8;
        } while (uVar20 != 0);
        iVar26 = iVar36 + iVar30 + iVar7 + iVar26 + iVar37 + iVar32 + iVar27 + iVar29 +
                 iVar38 + iVar34 + iVar6 + iVar31 + iVar39 + iVar35 + iVar28 + iVar33;
        if (uVar21 != uVar19) {
          uVar20 = uVar19;
          if ((uVar21 & 0xc) == 0) goto LAB_100001c80;
          goto LAB_100001c48;
        }
      }
    }
  }
  operator_delete__(pvVar13);
  if (param_1 < -2) goto LAB_100001d04;
  uVar21 = (ulong)uVar1 * (ulong)(param_1 + 1);
  iVar29 = param_1 * 2 + (param_1 << 1 | 1U) * uVar1 + (int)(uVar21 >> 1) * 3 +
           ((uint)((int)uVar21 * param_1) >> 1) * 0x55555556;
  if (iVar29 < 6) {
    iVar29 = 5;
  }
  if (0x3b < iVar29) {
    iVar29 = 0x3c;
  }
  goto LAB_100001d08;
}


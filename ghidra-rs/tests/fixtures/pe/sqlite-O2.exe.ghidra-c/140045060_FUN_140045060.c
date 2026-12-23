
uint FUN_140045060(double *param_1,double *param_2,int param_3,ulonglong *param_4)

{
  byte bVar1;
  uint *puVar2;
  longlong *plVar3;
  double dVar4;
  double dVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  undefined1 *puVar9;
  double dVar10;
  undefined8 uVar11;
  longlong lVar12;
  int iVar13;
  ulonglong uVar14;
  longlong *plVar15;
  longlong lVar16;
  uint uVar17;
  char *pcVar18;
  longlong *plVar19;
  ulonglong uVar20;
  longlong *plVar21;
  double dVar22;
  longlong lVar23;
  longlong local_98;
  uint local_90;
  uint local_8c;
  ulonglong *local_88;
  uint local_7c;
  double *local_78;
  double local_70;
  undefined8 local_68;
  undefined1 local_59;
  
  if (*(char *)((longlong)param_2 + 0x61) == '\0') {
    pcVar18 = "cannot VACUUM from within a transaction";
LAB_1400450a1:
    FUN_14004ddd0((ulonglong *)param_1,(longlong)param_2,(undefined8 *)pcVar18);
    return 1;
  }
  if (1 < *(int *)(param_2 + 0x1b)) {
    pcVar18 = "cannot VACUUM - SQL statements in progress";
    goto LAB_1400450a1;
  }
  uVar17 = *(uint *)((longlong)param_2 + 0x4c);
  local_88 = param_4;
  if (param_4 == (ulonglong *)0x0) {
    puVar9 = &DAT_1400fd294;
  }
  else {
    uVar6 = (uint)param_4[1];
    if ((0x4000400040004U >> ((ulonglong)uVar6 & 0x3f) & 1) == 0) {
      pcVar18 = "non-text filename";
      goto LAB_1400450a1;
    }
    if (((~uVar6 & 0x202) == 0) && (*(char *)((longlong)param_4 + 10) == '\x01')) {
      puVar9 = (undefined1 *)param_4[2];
LAB_140045123:
      uVar6 = uVar17;
    }
    else {
      if ((uVar6 & 1) != 0) {
        puVar9 = (undefined1 *)0x0;
        goto LAB_140045123;
      }
      puVar9 = (undefined1 *)FUN_140033110(param_4,1);
      uVar6 = *(uint *)((longlong)param_2 + 0x4c);
    }
    *(uint *)((longlong)param_2 + 0x4c) = uVar6 & 0xfffffff8 | 6;
  }
  dVar22 = param_2[6];
  local_8c = *(uint *)((longlong)param_2 + 0x2c);
  dVar4 = param_2[0xf];
  dVar5 = param_2[0x10];
  local_59 = *(undefined1 *)((longlong)param_2 + 0x6a);
  *(uint *)((longlong)param_2 + 0x2c) = local_8c | 6;
  param_2[6] = (double)((ulonglong)dVar22 & 0xfffffffeefffadfe | 0x201);
  *(undefined1 *)((longlong)param_2 + 0x6a) = 0;
  lVar23 = (longlong)param_3 * 0x20;
  puVar2 = *(uint **)((longlong)param_2[4] + 8 + lVar23);
  if (*(char *)(**(longlong **)(puVar2 + 2) + 0x10) == '\0') {
    local_68 = (longlong *)
               CONCAT44(local_68._4_4_,
                        (int)CONCAT71((int7)((ulonglong)param_1 >> 8),
                                      *(char *)(**(longlong **)(puVar2 + 2) + 0x14) == '\0'));
  }
  else {
    local_68 = (longlong *)((ulonglong)local_68._4_4_ << 0x20);
  }
  plVar21 = *(longlong **)((longlong)param_2[4] + lVar23);
  iVar13 = *(int *)(param_2 + 5);
  local_78 = param_1;
  uVar6 = FUN_140051f90(param_2,param_1,"ATTACH %Q AS vacuum_db",puVar9);
  *(uint *)((longlong)param_2 + 0x4c) = uVar17;
  if (uVar6 != 0) {
    lVar16 = 0;
    goto LAB_1400454f0;
  }
  dVar10 = param_2[4];
  lVar12 = (longlong)iVar13 * 0x20;
  lVar16 = (longlong)dVar10 + lVar12;
  plVar19 = *(longlong **)((longlong)dVar10 + 8 + lVar12);
  local_70 = dVar22;
  if (local_88 == (ulonglong *)0x0) {
LAB_14004522c:
    dVar22 = local_70;
    lVar12 = *(longlong *)(puVar2 + 2);
    *(undefined8 *)(lVar12 + 8) = *(undefined8 *)puVar2;
    local_7c = *(int *)(lVar12 + 0x34) - *(int *)(lVar12 + 0x38);
    if ((int)local_7c <= (int)(uint)*(byte *)(lVar12 + 0x26)) {
      local_7c = (uint)*(byte *)(lVar12 + 0x26);
    }
    iVar7 = *(int *)(*(longlong *)((longlong)dVar10 + 0x18 + lVar23) + 0x74);
    uVar14 = (ulonglong)iVar7;
    plVar15 = (longlong *)plVar19[1];
    plVar15[1] = *plVar19;
    lVar23 = *(longlong *)(*plVar15 + 0x118);
    *(int *)(lVar23 + 0x1c) = iVar7;
    if ((longlong)uVar14 < 0) {
      uVar14 = uVar14 * -0x400;
      uVar20 = (longlong)*(int *)(lVar23 + 0x28) + (longlong)*(int *)(lVar23 + 0x24);
      if ((uVar14 | uVar20) >> 0x20 == 0) {
        uVar20 = (uVar14 & 0xffffffff) / (uVar20 & 0xffffffff);
      }
      else {
        uVar20 = (longlong)uVar14 / (longlong)uVar20;
      }
      uVar14 = 1000000000;
      if ((longlong)uVar20 < 1000000000) {
        uVar14 = uVar20;
      }
    }
    (*DAT_14011caf8)(*(undefined8 *)(lVar23 + 0x40),uVar14);
    plVar15 = *(longlong **)(puVar2 + 2);
    plVar15[1] = *(longlong *)puVar2;
    lVar23 = *(longlong *)(*plVar15 + 0x118);
    uVar14 = (ulonglong)*(int *)(lVar23 + 0x1c);
    if ((longlong)uVar14 < 0) {
      uVar14 = uVar14 * -0x400;
      uVar20 = (longlong)*(int *)(lVar23 + 0x28) + (longlong)*(int *)(lVar23 + 0x24);
      if ((uVar14 | uVar20) >> 0x20 == 0) {
        uVar20 = (uVar14 & 0xffffffff) / (uVar20 & 0xffffffff);
      }
      else {
        uVar20 = (longlong)uVar14 / (longlong)uVar20;
      }
      uVar14 = 1000000000;
      if ((longlong)uVar20 < 1000000000) {
        uVar14 = uVar20;
      }
    }
    iVar7 = *(int *)(lVar23 + 0x20);
    if (*(int *)(lVar23 + 0x20) < (int)uVar14) {
      iVar7 = (int)uVar14;
    }
    plVar15 = (longlong *)*plVar19;
    plVar3 = (longlong *)plVar19[1];
    lVar23 = *plVar3;
    if (iVar7 != 0) {
      lVar12 = *(longlong *)(lVar23 + 0x118);
      if (iVar7 < 0) {
        uVar14 = (longlong)iVar7 * -0x400;
        uVar20 = (longlong)*(int *)(lVar12 + 0x28) + (longlong)*(int *)(lVar12 + 0x24);
        if ((uVar14 | uVar20) >> 0x20 == 0) {
          iVar7 = (int)((uVar14 & 0xffffffff) / (uVar20 & 0xffffffff));
        }
        else {
          iVar7 = (int)((longlong)uVar14 / (longlong)uVar20);
        }
      }
      *(int *)(lVar12 + 0x20) = iVar7;
    }
    plVar3[1] = (longlong)plVar15;
    *(undefined1 *)(lVar23 + 0xb) = 1;
    *(undefined4 *)(lVar23 + 0xc) = 0;
    *(byte *)(lVar23 + 0x19) = *(byte *)(lVar23 + 0x19) & 0xfe;
    uVar6 = FUN_140052130(param_2,local_78,(double *)"BEGIN");
    if (uVar6 != 0) goto LAB_1400454f0;
    uVar14 = FUN_14000ae00(puVar2,(ulonglong)((uint)(local_88 == (ulonglong *)0x0) * 2),(uint *)0x0,
                           plVar15);
    uVar6 = (uint)uVar14;
    if (uVar6 != 0) goto LAB_1400454f0;
    plVar15 = *(longlong **)(puVar2 + 2);
    if ((local_88 == (ulonglong *)0x0) && (*(char *)(*plVar15 + 9) == '\x05')) {
      *(undefined4 *)(param_2 + 0xe) = 0;
    }
    uVar11 = FUN_14001b730(plVar19,*(uint *)((longlong)plVar15 + 0x34),local_7c,0);
    uVar6 = 7;
    if ((int)uVar11 != 0) goto LAB_1400454f0;
    if ((char)local_68 != '\0') {
      uVar11 = FUN_14001b730(plVar19,*(uint *)(param_2 + 0xe),local_7c,0);
      uVar6 = 7;
      if ((int)uVar11 != 0) goto LAB_1400454f0;
    }
    uVar6 = 7;
    if (*(char *)((longlong)param_2 + 99) != '\0') goto LAB_1400454f0;
    iVar7 = (int)*(char *)((longlong)param_2 + 0x66);
    if (iVar7 < 0) {
      lVar23 = *(longlong *)(puVar2 + 2);
      *(undefined8 *)(lVar23 + 8) = *(undefined8 *)puVar2;
      if (*(char *)(lVar23 + 0x21) == '\0') {
        iVar7 = 0;
      }
      else {
        iVar7 = 2 - (uint)(*(char *)(lVar23 + 0x22) == '\0');
      }
    }
    FUN_140052220(plVar19,iVar7);
    *(char *)((longlong)param_2 + 0xc4) = (char)iVar13;
    uVar6 = FUN_140051f90(param_2,local_78,
                          "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'table\'AND name<>\'sqlite_sequence\' AND coalesce(rootpage,1)>0"
                          ,plVar21);
    if ((uVar6 != 0) ||
       (uVar6 = FUN_140051f90(param_2,local_78,
                              "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'index\'",plVar21),
       uVar6 != 0)) goto LAB_1400454f0;
    *(undefined1 *)((longlong)param_2 + 0xc4) = 0;
    uVar6 = FUN_140051f90(param_2,local_78,
                          "SELECT\'INSERT INTO vacuum_db.\'||quote(name)||\' SELECT*FROM\"%w\".\'||quote(name)FROM vacuum_db.sqlite_schema WHERE type=\'table\'AND coalesce(rootpage,1)>0"
                          ,plVar21);
    *(byte *)((longlong)param_2 + 0x2c) = *(byte *)((longlong)param_2 + 0x2c) & 0xfb;
    if (uVar6 != 0) goto LAB_1400454f0;
    local_68 = plVar19;
    uVar6 = FUN_140051f90(param_2,local_78,
                          "INSERT INTO vacuum_db.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN(\'view\',\'trigger\') OR(type=\'table\'AND rootpage=0)"
                          ,plVar21);
    if (uVar6 == 0) {
      uVar14 = 0xfffffffffffffffe;
      do {
        bVar1 = (&DAT_1400ffe61)[uVar14];
        FUN_140040770((longlong *)puVar2,(uint)bVar1,&local_90);
        plVar19 = (longlong *)(ulonglong)((byte)(&UNK_1400ffe62)[uVar14] + local_90);
        uVar20 = (ulonglong)(uint)bVar1;
        uVar6 = FUN_14000b8c0(local_68,(uint)bVar1,plVar19,plVar21);
        if (uVar6 != 0) goto LAB_1400452c3;
        uVar14 = uVar14 + 2;
      } while (uVar14 < 8);
      if (local_88 == (ulonglong *)0x0) {
        plVar15 = local_68;
        uVar6 = FUN_140052260((longlong *)puVar2,local_68,plVar19,plVar21);
        if ((uVar6 == 0) && (uVar6 = FUN_14004dfb0(local_68,plVar15,plVar19,plVar21), uVar6 == 0)) {
          lVar23 = local_68[1];
          *(longlong *)(lVar23 + 8) = *local_68;
          if (*(char *)(lVar23 + 0x21) == '\0') {
            iVar13 = 0;
          }
          else {
            iVar13 = 2 - (uint)(*(char *)(lVar23 + 0x22) == '\0');
          }
          FUN_140052220((undefined8 *)puVar2,iVar13);
          uVar11 = FUN_14001b730((longlong *)puVar2,*(uint *)(local_68[1] + 0x34),local_7c,1);
          uVar6 = (uint)uVar11;
        }
      }
      else {
        uVar6 = FUN_14004dfb0(local_68,uVar20,plVar19,plVar21);
      }
    }
  }
  else {
    local_98 = 0;
    lVar12 = **(longlong **)(*(longlong *)plVar19[1] + 0x48);
    if (lVar12 == 0) {
LAB_140045223:
      *(byte *)((longlong)param_2 + 0x2c) = *(byte *)((longlong)param_2 + 0x2c) | 8;
      goto LAB_14004522c;
    }
    iVar7 = (**(code **)(lVar12 + 0x30))(*(longlong **)(*(longlong *)plVar19[1] + 0x48),&local_98);
    if ((iVar7 == 0) && (local_98 < 1)) {
      dVar10 = param_2[4];
      goto LAB_140045223;
    }
    FUN_14004ddd0((ulonglong *)local_78,(longlong)param_2,(undefined8 *)"output file already exists"
                 );
    uVar6 = 1;
  }
LAB_1400452c3:
  dVar22 = local_70;
LAB_1400454f0:
  *(undefined1 *)((longlong)param_2 + 0xc4) = 0;
  *(uint *)((longlong)param_2 + 0x2c) = local_8c;
  param_2[6] = dVar22;
  param_2[0xf] = dVar4;
  param_2[0x10] = dVar5;
  *(undefined1 *)((longlong)param_2 + 0x6a) = local_59;
  plVar21 = *(longlong **)(puVar2 + 2);
  plVar21[1] = *(longlong *)puVar2;
  *(undefined1 *)((longlong)plVar21 + 0x26) = 0;
  if ((*(byte *)(plVar21 + 5) & 2) == 0) {
    uVar8 = *(int *)((longlong)plVar21 + 0x34) - (int)plVar21[7];
    uVar17 = 0;
    if (0 < (int)uVar8) {
      uVar17 = uVar8;
    }
    FUN_140021d10(*plVar21,(uint *)((longlong)plVar21 + 0x34),uVar17);
    *(uint *)(plVar21 + 7) = *(int *)((longlong)plVar21 + 0x34) - (uVar17 & 0xffff);
    *(byte *)(plVar21 + 5) = *(byte *)(plVar21 + 5) | 2;
  }
  *(undefined1 *)((longlong)param_2 + 0x61) = 1;
  if (lVar16 != 0) {
    FUN_140032110(*(longlong **)(lVar16 + 8));
    *(undefined8 *)(lVar16 + 8) = 0;
    *(undefined8 *)(lVar16 + 0x18) = 0;
  }
  FUN_14000b960((longlong)param_2);
  return uVar6;
}


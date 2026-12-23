
void FUN_14008c350(longlong *param_1,longlong *param_2,uint param_3,int param_4)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  longlong lVar4;
  longlong lVar5;
  undefined8 *puVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  longlong *plVar10;
  longlong lVar11;
  ushort uVar12;
  longlong lVar13;
  longlong lVar14;
  longlong *plVar15;
  longlong lVar16;
  uint uVar17;
  undefined8 *puVar18;
  uint uVar19;
  undefined8 *puVar20;
  uint uVar21;
  
  lVar4 = *param_1;
  plVar10 = (longlong *)param_1[2];
  lVar13 = (longlong)(int)param_3 * 0x20;
  puVar18 = (undefined8 *)(*(longlong *)(lVar4 + 0x20) + lVar13);
  if (plVar10 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar4 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar10 = FUN_1400119b0(param_1);
  }
  plVar15 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar15 = param_1;
  }
  uVar17 = 1 << ((byte)param_3 & 0x1f);
  if (((*(uint *)((longlong)plVar15 + 0x74) >> (param_3 & 0x1f) & 1) == 0) &&
     (*(uint *)((longlong)plVar15 + 0x74) = *(uint *)((longlong)plVar15 + 0x74) | uVar17,
     param_3 == 1)) {
    FUN_140020ab0(plVar15);
  }
  *(uint *)(plVar15 + 0xe) = *(uint *)(plVar15 + 0xe) | uVar17;
  *(byte *)(plVar15 + 4) = *(byte *)(plVar15 + 4) | 1;
  if (*(char *)((longlong)param_2 + 0x3f) == '\x01') {
    iVar8 = (int)plVar10[0x13];
    lVar11 = (longlong)iVar8;
    if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
      *(int *)(plVar10 + 0x13) = iVar8 + 1;
      lVar16 = plVar10[0x12];
      *(undefined1 *)(lVar16 + lVar11 * 0x18) = 0xa8;
      puVar20 = (undefined8 *)(lVar16 + 1 + lVar11 * 0x18);
      *puVar20 = 0;
      puVar20[1] = 0;
      *(undefined8 *)(lVar16 + 0x10 + lVar11 * 0x18) = 0;
      goto LAB_14008c446;
    }
    FUN_1400535b0((longlong)plVar10,0xa8,0,0,0);
    cVar1 = *(char *)((longlong)param_1 + 199);
  }
  else {
LAB_14008c446:
    cVar1 = *(char *)((longlong)param_1 + 199);
  }
  if (cVar1 == '\0') {
    lVar11 = *param_1;
    lVar16 = *(longlong *)(*(longlong *)(lVar11 + 0x20) + 0x38);
    puVar20 = (undefined8 *)param_2[0xb];
    plVar15 = *(longlong **)(lVar16 + 0x40);
    if (plVar15 != (longlong *)0x0) {
      lVar5 = param_2[0xc];
LAB_14008c492:
      puVar6 = (undefined8 *)plVar15[2];
      if ((puVar6[6] == lVar5) && (puVar6[1] != 0)) {
        lVar14 = 0;
        do {
          bVar2 = *(byte *)(puVar6[1] + lVar14);
          if (bVar2 == *(byte *)(*param_2 + lVar14)) {
            if ((ulonglong)bVar2 == 0) goto code_r0x00014008c4f3;
          }
          else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[*(byte *)(*param_2 + lVar14)]) break;
          lVar14 = lVar14 + 1;
        } while( true );
      }
      goto LAB_14008c49c;
    }
LAB_14008c53f:
    for (; puVar20 != (undefined8 *)0x0; puVar20 = (undefined8 *)puVar20[8]) {
      FUN_14008c860(param_1,puVar20);
    }
  }
  lVar11 = *param_2;
  if ((*(byte *)(param_2 + 6) & 8) != 0) {
    FUN_140082750(param_1,"DELETE FROM %Q.sqlite_sequence WHERE name=%Q",*puVar18,lVar11);
    lVar11 = *param_2;
  }
  FUN_140082750(param_1,"DELETE FROM %Q.sqlite_master WHERE tbl_name=%Q and type!=\'trigger\'",
                *puVar18,lVar11);
  cVar1 = *(char *)((longlong)param_2 + 0x3f);
  if (param_4 == 0) {
    if (cVar1 != '\x01') {
      uVar17 = *(uint *)(param_2 + 5);
      uVar21 = 0;
      while( true ) {
        uVar7 = uVar21 - 1;
        uVar21 = uVar17;
        if (uVar7 < uVar17) {
          uVar21 = 0;
        }
        for (lVar11 = param_2[2]; lVar11 != 0; lVar11 = *(longlong *)(lVar11 + 0x28)) {
          uVar3 = *(uint *)(lVar11 + 0x58);
          uVar19 = uVar21;
          if (uVar21 < uVar3) {
            uVar19 = uVar3;
          }
          if (uVar3 <= uVar7) {
            uVar21 = uVar19;
          }
        }
        if (uVar21 == 0) break;
        if (param_2[0xc] == 0) {
          iVar8 = -0x8000;
        }
        else {
          plVar15 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
          iVar8 = -1;
          do {
            iVar8 = iVar8 + 1;
            lVar11 = *plVar15;
            plVar15 = plVar15 + 4;
          } while (lVar11 != param_2[0xc]);
        }
        FUN_14008cc30(param_1,uVar21,iVar8);
      }
      cVar1 = *(char *)((longlong)param_2 + 0x3f);
      goto joined_r0x00014008c639;
    }
  }
  else {
joined_r0x00014008c639:
    if (cVar1 != '\x01') goto LAB_14008c6e2;
  }
  plVar15 = (longlong *)*param_2;
  iVar8 = (int)plVar10[0x13];
  if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
    lVar16 = (longlong)iVar8;
    *(int *)(plVar10 + 0x13) = iVar8 + 1;
    lVar11 = plVar10[0x12];
    *(undefined4 *)(lVar11 + lVar16 * 0x18) = 0xaa;
    *(uint *)(lVar11 + 4 + lVar16 * 0x18) = param_3;
    puVar18 = (undefined8 *)(lVar11 + 8 + lVar16 * 0x18);
    *puVar18 = 0;
    puVar18[1] = 0;
  }
  else {
    iVar8 = FUN_1400535b0((longlong)plVar10,0xaa,param_3,0,0);
  }
  if (*(char *)(*plVar10 + 99) == '\0') {
    if (iVar8 < 0) {
      iVar8 = (int)plVar10[0x13] + -1;
    }
    FUN_1400537b0(plVar10,(longlong)iVar8 * 0x18 + plVar10[0x12],plVar15,0);
  }
  plVar15 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar15 = param_1;
  }
  *(undefined1 *)((longlong)plVar15 + 0x21) = 1;
LAB_14008c6e2:
  plVar15 = (longlong *)*param_2;
  iVar8 = (int)plVar10[0x13];
  if (iVar8 < *(int *)((longlong)plVar10 + 0x9c)) {
    lVar16 = (longlong)iVar8;
    *(int *)(plVar10 + 0x13) = iVar8 + 1;
    lVar11 = plVar10[0x12];
    *(undefined4 *)(lVar11 + lVar16 * 0x18) = 0x95;
    *(uint *)(lVar11 + 4 + lVar16 * 0x18) = param_3;
    puVar18 = (undefined8 *)(lVar11 + 8 + lVar16 * 0x18);
    *puVar18 = 0;
    puVar18[1] = 0;
  }
  else {
    iVar8 = FUN_1400535b0((longlong)plVar10,0x95,param_3,0,0);
  }
  if (*(char *)(*plVar10 + 99) == '\0') {
    if (iVar8 < 0) {
      iVar8 = (int)plVar10[0x13] + -1;
    }
    FUN_1400537b0(plVar10,(longlong)iVar8 * 0x18 + plVar10[0x12],plVar15,0);
  }
  lVar11 = param_1[2];
  iVar9 = **(int **)(*(longlong *)(*param_1 + 0x20) + 0x18 + lVar13) + 1;
  iVar8 = *(int *)(lVar11 + 0x98);
  lVar16 = (longlong)iVar8;
  if (iVar8 < *(int *)(lVar11 + 0x9c)) {
    *(int *)(lVar11 + 0x98) = iVar8 + 1;
    lVar11 = *(longlong *)(lVar11 + 0x90);
    *(undefined4 *)(lVar11 + lVar16 * 0x18) = 0x62;
    *(uint *)(lVar11 + 4 + lVar16 * 0x18) = param_3;
    *(undefined4 *)(lVar11 + 8 + lVar16 * 0x18) = 1;
    *(int *)(lVar11 + 0xc + lVar16 * 0x18) = iVar9;
    *(undefined8 *)(lVar11 + 0x10 + lVar16 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(lVar11,0x62,param_3,1,iVar9);
  }
  lVar11 = *(longlong *)(*(longlong *)(lVar4 + 0x20) + 0x18 + lVar13);
  uVar12 = *(ushort *)(lVar11 + 0x72);
  if ((uVar12 & 2) != 0) {
    plVar10 = *(longlong **)(lVar11 + 0x10);
    if (plVar10 != (longlong *)0x0) {
      do {
        if (*(char *)(plVar10[2] + 0x3f) == '\x02') {
          FUN_1400555d0(lVar4,plVar10[2]);
        }
        plVar10 = (longlong *)*plVar10;
      } while (plVar10 != (longlong *)0x0);
      lVar11 = *(longlong *)(*(longlong *)(lVar4 + 0x20) + 0x18 + lVar13);
      uVar12 = *(ushort *)(lVar11 + 0x72);
    }
    *(ushort *)(lVar11 + 0x72) = uVar12 & 0xfffd;
  }
  return;
code_r0x00014008c4f3:
  if (lVar5 == lVar16) {
LAB_14008c49c:
    if ((*(char *)(puVar6 + 2) != -0x6b) || (*(longlong *)(lVar11 + 0x238) != 0))
    goto LAB_14008c483;
    puVar6[1] = *param_2;
    puVar6[6] = lVar5;
  }
  puVar6[8] = puVar20;
  puVar20 = puVar6;
LAB_14008c483:
  plVar15 = (longlong *)*plVar15;
  if (plVar15 == (longlong *)0x0) goto LAB_14008c53f;
  goto LAB_14008c492;
}


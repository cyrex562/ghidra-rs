
ulonglong FUN_140077ee0(longlong *param_1,byte *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  int iVar2;
  longlong *plVar3;
  uint *puVar4;
  char cVar5;
  int iVar6;
  undefined7 extraout_var;
  byte *pbVar7;
  longlong lVar8;
  uint *puVar9;
  ulonglong uVar10;
  longlong lVar11;
  uint uVar12;
  int iVar13;
  ulonglong uVar14;
  int iVar15;
  byte *pbVar16;
  
  iVar6 = (int)param_3;
  uVar14 = param_3 & 0xffffffff;
  puVar9 = (uint *)param_1[0xb];
  if ((puVar9 != (uint *)0x0 && iVar6 < 0) && (0 < (int)*puVar9)) {
    iVar15 = *puVar9 + 1;
    puVar4 = puVar9;
    do {
      if (((puVar4[7] & 8) != 0) &&
         (cVar5 = FUN_14007c680((longlong *)0x0,*(byte **)(puVar4 + 2),param_2,0xffffffff),
         (int)CONCAT71(extraout_var,cVar5) == 0)) {
        return (ulonglong)puVar4[8];
      }
      iVar15 = iVar15 + -1;
      puVar4 = puVar4 + 8;
    } while (1 < iVar15);
  }
  if (param_2 == (byte *)0x0) {
    pbVar16 = (byte *)0x0;
    if (puVar9 == (uint *)0x0) goto LAB_140077fc9;
LAB_140077f98:
    uVar12 = *puVar9;
    lVar8 = (longlong)(int)uVar12;
    if ((int)puVar9[1] <= (int)uVar12) {
      puVar9 = (uint *)FUN_1400b0150(*param_1,(int *)puVar9,(char *)pbVar16);
      goto LAB_140077fe4;
    }
    *puVar9 = uVar12 + 1;
    puVar4 = puVar9 + lVar8 * 8 + 4;
    puVar4[0] = 0;
    puVar4[1] = 0;
    puVar4[2] = 0;
    puVar4[3] = 0;
    (puVar9 + lVar8 * 8 + 8)[0] = 0;
    (puVar9 + lVar8 * 8 + 8)[1] = 0;
    *(byte **)(puVar9 + lVar8 * 8 + 2) = pbVar16;
  }
  else {
    pbVar7 = (byte *)FUN_14007fd20(*param_1,(char *)param_2,0,(undefined8 *)0x0);
    pbVar16 = (byte *)0x0;
    if (pbVar7 != (byte *)0x0) {
      if ((pbVar7[4] & 4) != 0) {
        plVar3 = (longlong *)param_1[2];
        iVar15 = (int)plVar3[0x13];
        if (iVar15 < *(int *)((longlong)plVar3 + 0x9c)) {
          lVar11 = (longlong)iVar15;
          *(int *)(plVar3 + 0x13) = iVar15 + 1;
          lVar8 = plVar3[0x12];
          *(undefined1 *)(lVar8 + lVar11 * 0x18) = 0x11;
          puVar1 = (undefined8 *)(lVar8 + 1 + lVar11 * 0x18);
          *puVar1 = 0;
          puVar1[1] = 0;
          *(undefined8 *)(lVar8 + 0x10 + lVar11 * 0x18) = 0;
        }
        else {
          iVar15 = FUN_1400535b0((longlong)plVar3,0x11,0,0,0);
        }
        *(undefined1 *)((longlong)param_1 + 0x23) = 0;
        if (*(char *)(*param_1 + 99) == '\0') {
          if (iVar6 < 0) {
            uVar12 = (int)param_1[7] + 1;
            uVar14 = (ulonglong)uVar12;
            *(uint *)(param_1 + 7) = uVar12;
          }
          if (param_1[2] != 0) {
            iVar13 = (int)uVar14;
            uVar10 = FUN_140074a40((ulonglong *)param_1,pbVar7,uVar14);
            iVar6 = (int)uVar10;
            if (iVar6 != iVar13) {
              cVar5 = ((pbVar7[6] & 0x20) == 0) + 'N';
              lVar8 = param_1[2];
              iVar2 = *(int *)(lVar8 + 0x98);
              lVar11 = (longlong)iVar2;
              if (iVar2 < *(int *)(lVar8 + 0x9c)) {
                *(int *)(lVar8 + 0x98) = iVar2 + 1;
                lVar8 = *(longlong *)(lVar8 + 0x90);
                *(char *)(lVar8 + lVar11 * 0x18) = cVar5;
                *(undefined2 *)(lVar8 + 2 + lVar11 * 0x18) = 0;
                *(int *)(lVar8 + 4 + lVar11 * 0x18) = iVar6;
                *(int *)(lVar8 + 8 + lVar11 * 0x18) = iVar13;
                *(undefined4 *)(lVar8 + 0xc + lVar11 * 0x18) = 0;
                *(undefined8 *)(lVar8 + 0x10 + lVar11 * 0x18) = 0;
                *(undefined1 *)(lVar8 + 1 + lVar11 * 0x18) = 0;
              }
              else {
                FUN_1400535b0(lVar8,cVar5,iVar6,iVar13,0);
              }
            }
          }
        }
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
        FUN_14004fd70(*param_1,(char *)pbVar7);
        iVar6 = (int)plVar3[0x13];
        if (*(char *)(*plVar3 + 99) != '\0') {
          DAT_14011eb70 = iVar6;
          return uVar14;
        }
        iVar13 = iVar6 + -1;
        if (-1 < iVar15) {
          iVar13 = iVar15;
        }
        *(int *)((longlong)iVar13 * 0x18 + plVar3[0x12] + 8) = iVar6;
        return uVar14;
      }
      pbVar16 = pbVar7;
    }
    if (puVar9 != (uint *)0x0) goto LAB_140077f98;
LAB_140077fc9:
    puVar9 = (uint *)FUN_1400b0080(*param_1,(char *)pbVar16);
LAB_140077fe4:
    if (puVar9 == (uint *)0x0) {
      puVar9 = (uint *)0x0;
      goto LAB_140078020;
    }
  }
  lVar8 = (longlong)(int)*puVar9;
  puVar9[lVar8 * 8 + -1] = (puVar9[lVar8 * 8 + -1] & 0xfffffff7) + ((uint)(param_3 >> 0x1f) & 1) * 8
  ;
  if (iVar6 < 0) {
    uVar12 = (int)param_1[7] + 1;
    uVar14 = (ulonglong)uVar12;
    *(uint *)(param_1 + 7) = uVar12;
  }
  puVar9[lVar8 * 8] = (uint)uVar14;
LAB_140078020:
  param_1[0xb] = (longlong)puVar9;
  return uVar14;
}


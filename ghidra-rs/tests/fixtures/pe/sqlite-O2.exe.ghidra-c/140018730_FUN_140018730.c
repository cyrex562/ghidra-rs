
/* WARNING: Removing unreachable block (ram,0x000140018945) */

undefined1 (*) [16]
FUN_140018730(longlong param_1,byte *param_2,int param_3,uint param_4,char param_5)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  undefined1 (*pauVar6) [16];
  uint *puVar7;
  uint *puVar8;
  byte *pbVar9;
  ulonglong uVar10;
  longlong lVar11;
  byte bVar12;
  bool bVar13;
  
  if (param_2 == (byte *)0x0) {
    uVar2 = 0;
  }
  else {
    uVar2 = FUN_1400d1d60((longlong)param_2);
    uVar2 = uVar2 & 0x3fffffff;
  }
  puVar8 = (uint *)(param_1 + 0x250);
  if (*(longlong *)(param_1 + 0x260) == 0) {
    puVar7 = (uint *)(param_1 + 0x254);
  }
  else {
    bVar1 = *param_2;
    if (bVar1 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      pbVar9 = param_2;
      do {
        pbVar9 = pbVar9 + 1;
        uVar3 = ((byte)(&DAT_1400fd2b0)[bVar1] + uVar3) * -0x61c8864f;
        bVar1 = *pbVar9;
      } while (bVar1 != 0);
    }
    puVar7 = (uint *)(*(longlong *)(param_1 + 0x260) +
                     ((ulonglong)uVar3 % (ulonglong)*puVar8) * 0x10);
    puVar8 = puVar7;
  }
  uVar3 = *puVar7;
  puVar7 = (uint *)&DAT_14011eb38;
  if (uVar3 != 0) {
    puVar8 = puVar8 + 2;
LAB_1400187f7:
    puVar8 = *(uint **)puVar8;
    uVar3 = uVar3 - 1;
    lVar11 = 0;
    do {
      bVar1 = *(byte *)(*(longlong *)(puVar8 + 6) + lVar11);
      if (bVar1 == param_2[lVar11]) {
        if ((ulonglong)bVar1 == 0) {
          puVar7 = puVar8;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[param_2[lVar11]]) goto LAB_140018840;
      lVar11 = lVar11 + 1;
    } while( true );
  }
LAB_140018849:
  pauVar5 = *(undefined1 (**) [16])(puVar7 + 4);
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    if (param_5 == '\0') {
LAB_14001894a:
      pauVar6 = (undefined1 (*) [16])0x0;
      goto LAB_14001894d;
    }
    goto LAB_140018912;
  }
  pauVar6 = (undefined1 (*) [16])0x0;
  bVar1 = 0;
  do {
    bVar12 = 4;
    if (param_3 == (char)(*pauVar5)[0]) {
LAB_14001889f:
      if ((*(uint *)(*pauVar5 + 4) & 3) == (param_4 & 0xff)) {
        bVar12 = bVar12 | 2;
      }
      else {
        bVar12 = bVar12 + (((*(uint *)(*pauVar5 + 4) & param_4 & 0xff) >> 1 & 1) != 0);
      }
    }
    else if (param_3 == -2) {
      bVar12 = 6;
      if (*(longlong *)(pauVar5[1] + 8) == 0) {
        bVar12 = 0;
      }
    }
    else {
      bVar12 = 0;
      if ((char)(*pauVar5)[0] < '\0') {
        bVar12 = 1;
        goto LAB_14001889f;
      }
    }
    if (bVar1 < bVar12) {
      pauVar6 = pauVar5;
      bVar1 = bVar12;
    }
    pauVar5 = *(undefined1 (**) [16])pauVar5[1];
  } while (pauVar5 != (undefined1 (*) [16])0x0);
  if (param_5 != '\0') goto LAB_1400188f4;
  if (pauVar6 == (undefined1 (*) [16])0x0) goto LAB_14001894a;
  if ((*(byte *)(param_1 + 0x2c) & 2) == 0) goto LAB_140018b3d;
LAB_14001894d:
  pauVar5 = (undefined1 (*) [16])(&DAT_14011e990)[((byte)(&DAT_1400fd2b0)[*param_2] + uVar2) % 0x17]
  ;
  if (pauVar5 != (undefined1 (*) [16])0x0) {
LAB_14001898d:
    lVar11 = 0;
    do {
      bVar1 = *(byte *)(*(longlong *)(pauVar5[3] + 8) + lVar11);
      if (bVar1 == param_2[lVar11]) {
        if ((ulonglong)bVar1 == 0) {
          bVar1 = 0;
          goto LAB_140018ab4;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[param_2[lVar11]]) goto LAB_1400189c8;
      lVar11 = lVar11 + 1;
    } while( true );
  }
  bVar13 = false;
  goto joined_r0x000140018903;
LAB_140018840:
  if (uVar3 == 0) goto LAB_140018849;
  goto LAB_1400187f7;
LAB_1400189c8:
  pauVar5 = *(undefined1 (**) [16])pauVar5[4];
  bVar1 = 0;
  if (pauVar5 == (undefined1 (*) [16])0x0) goto LAB_1400188f4;
  goto LAB_14001898d;
  while( true ) {
    if (bVar1 < bVar12) {
      pauVar6 = pauVar5;
      bVar1 = bVar12;
    }
    pauVar5 = *(undefined1 (**) [16])pauVar5[1];
    if (pauVar5 == (undefined1 (*) [16])0x0) break;
LAB_140018ab4:
    bVar12 = 4;
    if (param_3 == (char)(*pauVar5)[0]) {
LAB_140018ac3:
      if ((*(uint *)(*pauVar5 + 4) & 3) == (param_4 & 0xff)) {
        bVar12 = bVar12 | 2;
      }
      else {
        bVar12 = bVar12 + (((*(uint *)(*pauVar5 + 4) & param_4 & 0xff) >> 1 & 1) != 0);
      }
    }
    else if (param_3 == -2) {
      bVar12 = 6;
      if (*(longlong *)(pauVar5[1] + 8) == 0) {
        bVar12 = 0;
      }
    }
    else {
      bVar12 = 0;
      if ((char)(*pauVar5)[0] < '\0') {
        bVar12 = 1;
        goto LAB_140018ac3;
      }
    }
  }
LAB_1400188f4:
  bVar13 = param_5 != '\0';
  if ((bVar13) && (bVar1 < 6)) {
LAB_140018912:
    uVar10 = (ulonglong)(uVar2 + 0x49);
    if (param_1 == 0) {
      pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar10);
    }
    else {
      pauVar5 = (undefined1 (*) [16])FUN_14001cfd0(param_1,uVar10);
    }
    if (pauVar5 == (undefined1 (*) [16])0x0) {
      return (undefined1 (*) [16])0x0;
    }
    FUN_1400d1de0(pauVar5,0,uVar10);
    pbVar9 = pauVar5[4] + 8;
    *(byte **)(pauVar5[3] + 8) = pbVar9;
    (*pauVar5)[0] = (char)param_3;
    *(uint *)(*pauVar5 + 4) = param_4 & 0xff;
    FUN_1400d2d90((undefined8 *)pbVar9,(undefined8 *)param_2,(ulonglong)(uVar2 + 1));
    bVar1 = pauVar5[4][8];
    if (bVar1 != 0) {
      pbVar9 = pauVar5[4] + 9;
      do {
        pbVar9[-1] = (&DAT_1400fd2b0)[bVar1];
        bVar1 = *pbVar9;
        pbVar9 = pbVar9 + 1;
      } while (bVar1 != 0);
      pbVar9 = *(byte **)(pauVar5[3] + 8);
    }
    pauVar6 = (undefined1 (*) [16])FUN_14004e370((uint *)(param_1 + 0x250),pbVar9,(longlong)pauVar5)
    ;
    if (pauVar6 != pauVar5) {
      *(undefined1 (**) [16])pauVar5[1] = pauVar6;
      return pauVar5;
    }
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)pauVar5);
      goto LAB_140018bbc;
    }
    if (pauVar5 < *(undefined1 (**) [16])(param_1 + 0x1f0)) {
      if (*(undefined1 (**) [16])(param_1 + 0x1e0) <= pauVar5) {
        *(undefined8 *)*pauVar5 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined1 (**) [16])(param_1 + 0x1d8) = pauVar5;
        goto LAB_140018bbc;
      }
      if (*(undefined1 (**) [16])(param_1 + 0x1e8) <= pauVar5) {
        *(undefined8 *)*pauVar5 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined1 (**) [16])(param_1 + 0x1c8) = pauVar5;
        goto LAB_140018bbc;
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(pauVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar5);
LAB_140018bbc:
    if (*(char *)(param_1 + 99) != '\0') {
      return (undefined1 (*) [16])0x0;
    }
    if (*(char *)(param_1 + 100) != '\0') {
      return (undefined1 (*) [16])0x0;
    }
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xe4)) {
      *(undefined4 *)(param_1 + 0x198) = 1;
    }
    *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
    *(undefined2 *)(param_1 + 0x1a4) = 0;
    if (*(longlong *)(param_1 + 0x160) == 0) {
      return (undefined1 (*) [16])0x0;
    }
    *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
    return (undefined1 (*) [16])0x0;
  }
joined_r0x000140018903:
  if (pauVar6 == (undefined1 (*) [16])0x0) {
    return (undefined1 (*) [16])0x0;
  }
  if (bVar13) {
    return pauVar6;
  }
LAB_140018b3d:
  if (*(longlong *)(pauVar6[1] + 8) == 0) {
    return (undefined1 (*) [16])0x0;
  }
  return pauVar6;
}


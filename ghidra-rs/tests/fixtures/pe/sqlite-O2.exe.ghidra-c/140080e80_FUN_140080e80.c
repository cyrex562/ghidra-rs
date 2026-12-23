
ulonglong FUN_140080e80(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  byte bVar2;
  byte *pbVar3;
  longlong *plVar4;
  ulonglong uVar5;
  int iVar6;
  byte bVar7;
  longlong lVar8;
  
  if (param_2 == (undefined8 *)0x0) {
    return 0xffffffff;
  }
  puVar1 = (undefined8 *)*param_2;
  if (puVar1 == (undefined8 *)0x0) {
    return 0xffffffff;
  }
  uVar5 = (ulonglong)*(uint *)(param_2 + 1);
  pbVar3 = (byte *)FUN_14001cfd0(param_1,uVar5 + 1);
  if (pbVar3 == (byte *)0x0) {
    return 0xffffffff;
  }
  FUN_1400d2d90((undefined8 *)pbVar3,puVar1,uVar5);
  pbVar3[uVar5] = 0;
  bVar7 = *pbVar3;
  if ((char)(&DAT_1400fd560)[bVar7] < '\0') {
    bVar2 = 0x5d;
    if (bVar7 != 0x5b) {
      bVar2 = bVar7;
    }
    iVar6 = 1;
    uVar5 = 0;
    do {
      bVar7 = pbVar3[iVar6];
      if (pbVar3[iVar6] == bVar2) {
        if (pbVar3[(longlong)iVar6 + 1] != bVar2) goto LAB_140080f3c;
        iVar6 = iVar6 + 1;
        bVar7 = bVar2;
      }
      pbVar3[uVar5] = bVar7;
      uVar5 = uVar5 + 1;
      iVar6 = iVar6 + 1;
    } while( true );
  }
LAB_140080f42:
  uVar5 = (ulonglong)(*(int *)(param_1 + 0x28) - 1);
  if (0 < *(int *)(param_1 + 0x28)) {
    plVar4 = (longlong *)(uVar5 * 0x20 + *(longlong *)(param_1 + 0x20));
    do {
      if (*plVar4 != 0) {
        lVar8 = 0;
        do {
          bVar7 = *(byte *)(*plVar4 + lVar8);
          if (bVar7 == pbVar3[lVar8]) {
            if ((ulonglong)bVar7 == 0) goto LAB_140080ffd;
          }
          else if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[pbVar3[lVar8]]) break;
          lVar8 = lVar8 + 1;
        } while( true );
      }
      iVar6 = (int)uVar5;
      if (iVar6 == 0) {
        lVar8 = 0;
        do {
          bVar7 = (&DAT_1400ff83a)[lVar8];
          if (bVar7 == pbVar3[lVar8]) {
            if ((ulonglong)bVar7 == 0) {
              uVar5 = 0;
              goto LAB_140080ffd;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar7] != (&DAT_1400fd2b0)[pbVar3[lVar8]]) break;
          lVar8 = lVar8 + 1;
        } while( true );
      }
      plVar4 = plVar4 + -4;
      uVar5 = (ulonglong)(iVar6 - 1);
    } while (0 < iVar6);
    uVar5 = 0xffffffff;
LAB_140080ffd:
    if (param_1 == 0) goto LAB_140081031;
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)pbVar3);
    return uVar5;
  }
  if (pbVar3 < *(byte **)(param_1 + 0x1f0)) {
    if (*(byte **)(param_1 + 0x1e0) <= pbVar3) {
      *(undefined8 *)pbVar3 = *(undefined8 *)(param_1 + 0x1d8);
      *(byte **)(param_1 + 0x1d8) = pbVar3;
      return uVar5;
    }
    if (*(byte **)(param_1 + 0x1e8) <= pbVar3) {
      *(undefined8 *)pbVar3 = *(undefined8 *)(param_1 + 0x1c8);
      *(byte **)(param_1 + 0x1c8) = pbVar3;
      return uVar5;
    }
  }
LAB_140081031:
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(pbVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar3);
  return uVar5;
LAB_140080f3c:
  pbVar3[uVar5 & 0xffffffff] = 0;
  goto LAB_140080f42;
}


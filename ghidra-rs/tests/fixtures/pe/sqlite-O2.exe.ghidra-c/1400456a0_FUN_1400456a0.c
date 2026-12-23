
int FUN_1400456a0(longlong param_1,int param_2,byte *param_3,undefined8 *param_4)

{
  ulonglong uVar1;
  byte bVar2;
  byte *pbVar3;
  undefined *puVar4;
  uint uVar5;
  int iVar6;
  undefined8 *puVar7;
  uint *puVar8;
  undefined8 uVar9;
  longlong *plVar10;
  longlong lVar11;
  byte *pbVar12;
  longlong *plVar13;
  uint *puVar14;
  
  puVar7 = (undefined8 *)
           FUN_14001a970(param_1,param_3,
                         *(longlong *)(*(longlong *)(param_1 + 0x20) + (longlong)param_2 * 0x20));
  pbVar3 = *(byte **)puVar7[9];
  puVar14 = (uint *)(param_1 + 0x220);
  if (*(longlong *)(param_1 + 0x230) == 0) {
    puVar8 = (uint *)(param_1 + 0x224);
  }
  else {
    bVar2 = *pbVar3;
    if (bVar2 == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      pbVar12 = pbVar3;
      do {
        pbVar12 = pbVar12 + 1;
        uVar5 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar5) * -0x61c8864f;
        bVar2 = *pbVar12;
      } while (bVar2 != 0);
    }
    puVar14 = (uint *)(*(longlong *)(param_1 + 0x230) +
                      ((ulonglong)uVar5 % (ulonglong)*puVar14) * 0x10);
    puVar8 = puVar14;
  }
  uVar5 = *puVar8;
  puVar8 = (uint *)&DAT_14011eb38;
  if (uVar5 != 0) {
    puVar14 = puVar14 + 2;
LAB_140045764:
    puVar14 = *(uint **)puVar14;
    uVar5 = uVar5 - 1;
    lVar11 = 0;
    do {
      bVar2 = *(byte *)(*(longlong *)(puVar14 + 6) + lVar11);
      if (bVar2 == pbVar3[lVar11]) {
        if ((ulonglong)bVar2 == 0) {
          puVar8 = puVar14;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar3[lVar11]]) goto LAB_1400457b0;
      lVar11 = lVar11 + 1;
    } while( true );
  }
LAB_1400457b9:
  plVar10 = *(longlong **)(puVar8 + 4);
  if (plVar10 == (longlong *)0x0) {
LAB_140045810:
    uVar9 = FUN_140011980();
    *param_4 = uVar9;
    return 1;
  }
  puVar4 = *(undefined **)(*plVar10 + 8);
  if ((puVar4 == (undefined *)0x0) || (*(longlong *)(*plVar10 + 0x28) == 0)) goto LAB_140045810;
  iVar6 = FUN_140052370(param_1,puVar7,plVar10,puVar4,param_4);
  if (iVar6 != 0) {
    return iVar6;
  }
  plVar10 = (longlong *)puVar7[10];
  if (plVar10 == (longlong *)0x0) {
    return 0;
  }
  plVar13 = puVar7 + 10;
  while (*plVar10 != param_1) {
    plVar10 = (longlong *)plVar10[5];
    if (plVar10 == (longlong *)0x0) {
      return 0;
    }
  }
  lVar11 = (longlong)*(int *)(param_1 + 0x21c);
  if (0x33333332 < *(int *)(param_1 + 0x21c) * -0x33333333 + 0x19999999U) goto LAB_1400458e0;
  uVar1 = lVar11 * 8 + 0x28;
  puVar7 = *(undefined8 **)(param_1 + 0x240);
  if (puVar7 == (undefined8 *)0x0) {
    puVar7 = FUN_14001cfd0(param_1,uVar1);
LAB_1400458af:
    if (puVar7 == (undefined8 *)0x0) {
      return 7;
    }
    lVar11 = (longlong)*(int *)(param_1 + 0x21c);
  }
  else {
    if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) {
LAB_1400458a7:
      puVar7 = FUN_14001d080(param_1,puVar7,uVar1);
      goto LAB_1400458af;
    }
    if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
      if ((puVar7 < *(undefined8 **)(param_1 + 0x1e8)) || (*(ushort *)(param_1 + 0x1a6) < uVar1))
      goto LAB_1400458a7;
    }
    else if (0x80 < uVar1) goto LAB_1400458a7;
  }
  puVar7[lVar11 + 2] = 0;
  (puVar7 + lVar11 + 2)[1] = 0;
  puVar7[lVar11] = 0;
  (puVar7 + lVar11)[1] = 0;
  puVar7[lVar11 + 4] = 0;
  *(undefined8 **)(param_1 + 0x240) = puVar7;
LAB_1400458e0:
  do {
    plVar10 = (longlong *)*plVar13;
    plVar13 = plVar10 + 5;
  } while (*plVar10 != param_1);
  iVar6 = *(int *)(param_1 + 0x21c);
  *(int *)(param_1 + 0x21c) = iVar6 + 1;
  *(longlong **)(*(longlong *)(param_1 + 0x240) + (longlong)iVar6 * 8) = plVar10;
  *(int *)(plVar10 + 3) = (int)plVar10[3] + 1;
  return 0;
LAB_1400457b0:
  if (uVar5 == 0) goto LAB_1400457b9;
  goto LAB_140045764;
}


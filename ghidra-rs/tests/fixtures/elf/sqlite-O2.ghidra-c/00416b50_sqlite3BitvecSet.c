
uint sqlite3BitvecSet(uint *param_1,int param_2)

{
  byte *pbVar1;
  uint uVar2;
  uint uVar3;
  int *piVar4;
  long lVar5;
  ulong uVar6;
  int *piVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  uint *puVar10;
  byte bVar11;
  
  bVar11 = 0;
  if (param_1 == (uint *)0x0) {
    return 0;
  }
  uVar2 = param_2 - 1;
  uVar3 = *param_1;
  while (puVar10 = param_1, 0xf80 < uVar3) {
    while( true ) {
      uVar3 = puVar10[2];
      if (uVar3 == 0) {
        uVar3 = uVar2 + 1;
        uVar6 = (ulong)(uVar2 % 0x7c);
        uVar2 = puVar10[uVar6 + 4];
        if (uVar2 != 0) goto LAB_00416d80;
        uVar2 = puVar10[1];
        if (0x7a < uVar2) goto LAB_00416c98;
        goto LAB_00416dd2;
      }
      uVar6 = (ulong)uVar2;
      uVar2 = uVar2 % uVar3;
      lVar5 = uVar6 / uVar3 + 2;
      param_1 = *(uint **)(puVar10 + lVar5 * 2);
      if (param_1 != (uint *)0x0) break;
      param_1 = (uint *)sqlite3Malloc(0x200);
      if (param_1 == (uint *)0x0) {
        (puVar10 + lVar5 * 2)[0] = 0;
        (puVar10 + lVar5 * 2)[1] = 0;
        goto LAB_00416c48;
      }
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[0x7e] = 0;
      param_1[0x7f] = 0;
      puVar8 = (undefined8 *)((ulong)(param_1 + 2) & 0xfffffffffffffff8);
      for (uVar6 = (ulong)(((int)param_1 -
                           (int)(undefined8 *)((ulong)(param_1 + 2) & 0xfffffffffffffff8)) + 0x200U
                          >> 3); uVar6 != 0; uVar6 = uVar6 - 1) {
        *puVar8 = 0;
        puVar8 = puVar8 + (ulong)bVar11 * -2 + 1;
      }
      *param_1 = uVar3;
      *(uint **)(puVar10 + lVar5 * 2) = param_1;
      puVar10 = param_1;
      if (uVar3 < 0xf81) goto LAB_00416c10;
    }
    uVar3 = *param_1;
  }
LAB_00416c10:
  pbVar1 = (byte *)((long)param_1 + (ulong)(uVar2 >> 3) + 0x10);
  *pbVar1 = *pbVar1 | (byte)(1 << ((byte)uVar2 & 7));
  return 0;
LAB_00416d80:
  if (uVar3 == uVar2) {
    return 0;
  }
  uVar2 = (int)uVar6 + 1;
  uVar6 = (ulong)uVar2;
  if (uVar2 == 0x7c) {
    uVar2 = puVar10[4];
    uVar6 = (ulong)uVar2;
    if (uVar2 == 0) goto LAB_00416dc2;
    if (uVar2 == uVar3) {
      return 0;
    }
    if (puVar10[5] == 0) {
      uVar6 = 1;
      goto LAB_00416dc2;
    }
    if (uVar3 == puVar10[5]) {
      return 0;
    }
    uVar6 = 2;
  }
  uVar2 = puVar10[uVar6 + 4];
  if (uVar2 == 0) {
LAB_00416dc2:
    uVar2 = puVar10[1];
    if (0x3d < uVar2) {
LAB_00416c98:
      piVar4 = (int *)sqlite3Malloc(0x1f0);
      if (piVar4 == (int *)0x0) {
LAB_00416c48:
        uVar3 = 7;
      }
      else {
        *(undefined8 *)piVar4 = *(undefined8 *)(puVar10 + 4);
        *(undefined8 *)(piVar4 + 0x7a) = *(undefined8 *)(puVar10 + 0x7e);
        lVar5 = (long)piVar4 - (long)((ulong)(piVar4 + 2) & 0xfffffffffffffff8);
        puVar8 = (undefined8 *)((long)(puVar10 + 4) - lVar5);
        puVar9 = (undefined8 *)((ulong)(piVar4 + 2) & 0xfffffffffffffff8);
        for (uVar6 = (ulong)((int)lVar5 + 0x1f0U >> 3); uVar6 != 0; uVar6 = uVar6 - 1) {
          *puVar9 = *puVar8;
          puVar8 = puVar8 + (ulong)bVar11 * -2 + 1;
          puVar9 = puVar9 + (ulong)bVar11 * -2 + 1;
        }
        puVar10[4] = 0;
        puVar10[5] = 0;
        puVar10[0x7e] = 0;
        puVar10[0x7f] = 0;
        puVar8 = (undefined8 *)((ulong)(puVar10 + 6) & 0xfffffffffffffff8);
        for (uVar6 = (ulong)(((int)(puVar10 + 4) -
                             (int)(undefined8 *)((ulong)(puVar10 + 6) & 0xfffffffffffffff8)) +
                             0x1f0U >> 3); uVar6 != 0; uVar6 = uVar6 - 1) {
          *puVar8 = 0;
          puVar8 = puVar8 + (ulong)bVar11 * -2 + 1;
        }
        puVar10[2] = (uint)(((ulong)*puVar10 + 0x3d) / 0x3e);
        uVar3 = sqlite3BitvecSet(puVar10,uVar3);
        piVar7 = piVar4;
        do {
          if (*piVar7 != 0) {
            uVar2 = sqlite3BitvecSet(puVar10);
            uVar3 = uVar3 | uVar2;
          }
          piVar7 = piVar7 + 1;
        } while (piVar4 + 0x7c != piVar7);
        sqlite3_free(piVar4);
      }
      return uVar3;
    }
LAB_00416dd2:
    puVar10[1] = uVar2 + 1;
    puVar10[uVar6 + 4] = uVar3;
    return 0;
  }
  goto LAB_00416d80;
}


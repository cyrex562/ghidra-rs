
void sqlite3BeginTransaction(long *param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  char *pcVar3;
  undefined4 uVar4;
  long lVar5;
  undefined4 *puVar6;
  undefined1 *puVar7;
  long *plVar8;
  ulong uVar9;
  undefined4 uVar10;
  long lVar11;
  long lVar12;
  
  lVar11 = *param_1;
  if (((*(code **)(lVar11 + 0x1f0) == (code *)0x0) || (*(char *)(lVar11 + 0xc5) != '\0')) ||
     (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_01087244:
    plVar8 = (long *)param_1[2];
    if (plVar8 == (long *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      plVar8 = (long *)sqlite3VdbeCreate();
      if (plVar8 == (long *)0x0) {
        return;
      }
    }
    if ((param_2 != 7) && (0 < *(int *)(lVar11 + 0x28))) {
      uVar9 = 0;
      uVar10 = 1;
      if (param_2 == 9) {
        uVar10 = 2;
      }
      lVar12 = 8;
      do {
        lVar5 = *(long *)(*(long *)(lVar11 + 0x20) + lVar12);
        if ((lVar5 == 0) || ((*(ushort *)(*(long *)(lVar5 + 8) + 0x28) & 1) == 0)) {
          uVar4 = uVar10;
        }
        else {
          uVar4 = 0;
        }
        iVar1 = (int)plVar8[0x13];
        if (iVar1 < *(int *)((long)plVar8 + 0x9c)) {
          puVar6 = (undefined4 *)(plVar8[0x12] + (long)iVar1 * 0x18);
          *(int *)(plVar8 + 0x13) = iVar1 + 1;
          *puVar6 = 2;
          puVar6[1] = (uint)uVar9;
          puVar6[2] = uVar4;
          puVar6[3] = 0;
          *(undefined8 *)(puVar6 + 4) = 0;
        }
        else {
          growOp3(plVar8,2,uVar9 & 0xffffffff,uVar4,0);
        }
        uVar2 = 1 << (ulong)((uint)uVar9 & 0x1f);
        *(uint *)(plVar8 + 0x1a) = *(uint *)(plVar8 + 0x1a) | uVar2;
        if ((uVar9 != 1) &&
           (*(char *)(*(long *)(*(long *)(*plVar8 + 0x20) + lVar12) + 0x11) != '\0')) {
          *(uint *)((long)plVar8 + 0xd4) = *(uint *)((long)plVar8 + 0xd4) | uVar2;
        }
        uVar9 = uVar9 + 1;
        lVar12 = lVar12 + 0x20;
      } while ((long)uVar9 < (long)*(int *)(lVar11 + 0x28));
    }
    iVar1 = (int)plVar8[0x13];
    if (*(int *)((long)plVar8 + 0x9c) <= iVar1) {
      growOp3(plVar8,1,0,0,0);
      return;
    }
    puVar7 = (undefined1 *)(plVar8[0x12] + (long)iVar1 * 0x18);
    *(int *)(plVar8 + 0x13) = iVar1 + 1;
    *puVar7 = 1;
    *(undefined8 *)(puVar7 + 9) = 0;
    *(undefined8 *)(puVar7 + 1) = 0;
    *(undefined8 *)(puVar7 + 0x10) = 0;
  }
  else {
    uVar2 = (**(code **)(lVar11 + 0x1f0))
                      (*(undefined8 *)(lVar11 + 0x1f8),0x16,"BEGIN",0,0,param_1[0x2a]);
    if (uVar2 == 1) {
      uVar10 = 0x17;
      pcVar3 = "not authorized";
    }
    else {
      if ((uVar2 & 0xfffffffd) == 0) {
        if (uVar2 != 0) {
          return;
        }
        goto LAB_01087244;
      }
      uVar10 = 1;
      pcVar3 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar3);
    *(undefined4 *)(param_1 + 3) = uVar10;
  }
  return;
}


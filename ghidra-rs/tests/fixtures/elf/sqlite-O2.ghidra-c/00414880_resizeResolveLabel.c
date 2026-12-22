
void resizeResolveLabel(long *param_1,long param_2,int param_3)

{
  undefined4 uVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  int iVar5;
  
  iVar5 = 10 - *(int *)((long)param_1 + 0x44);
  uVar3 = param_1[10];
  lVar2 = *param_1;
  uVar4 = (long)iVar5 * 4;
  if (uVar3 == 0) {
    uVar4 = sqlite3DbMallocRawNN(lVar2,uVar4);
    if (uVar4 == 0) goto LAB_0041493b;
  }
  else {
    if (uVar3 < *(ulong *)(lVar2 + 0x1e8)) {
      if (uVar3 < *(ulong *)(lVar2 + 0x1d8)) {
        if ((*(ulong *)(lVar2 + 0x1e0) <= uVar3) && (uVar4 <= *(ushort *)(lVar2 + 0x19e))) {
          uVar4 = uVar3;
          goto LAB_004148e7;
        }
      }
      else if (uVar4 < 0x81) goto LAB_004148eb;
    }
    uVar4 = dbReallocFinish(lVar2,uVar3);
    if (uVar4 == 0) {
      sqlite3DbFreeNN(lVar2,uVar3);
LAB_0041493b:
      param_1[10] = 0;
      *(undefined4 *)(param_1 + 9) = 0;
      return;
    }
  }
LAB_004148e7:
  param_1[10] = uVar4;
  uVar3 = uVar4;
LAB_004148eb:
  uVar1 = *(undefined4 *)(param_2 + 0x98);
  *(int *)(param_1 + 9) = iVar5;
  *(undefined4 *)(uVar3 + (long)param_3 * 4) = uVar1;
  return;
}


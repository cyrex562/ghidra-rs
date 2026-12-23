
void constInsert(undefined8 *param_1,long param_2,undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  char cVar2;
  long lVar3;
  long *plVar4;
  ulong uVar5;
  
  if ((((*(byte *)(param_2 + 4) >> 3 & 1) == 0) &&
      (cVar2 = sqlite3ExprAffinity(param_3), cVar2 == '\0')) &&
     ((lVar3 = sqlite3ExprCompareCollSeq(*param_1,param_4), lVar3 == 0 ||
      (*(code **)(lVar3 + 0x18) == binCollFunc)))) {
    uVar1 = *(uint *)(param_1 + 2);
    uVar5 = (ulong)uVar1;
    if (0 < (int)uVar1) {
      plVar4 = (long *)param_1[4];
      do {
        if ((*(int *)(*plVar4 + 0x2c) == *(int *)(param_2 + 0x2c)) &&
           (*(short *)(*plVar4 + 0x30) == *(short *)(param_2 + 0x30))) {
          return;
        }
        uVar5 = uVar5 - 1;
        plVar4 = plVar4 + 2;
      } while (uVar5 != 0);
    }
    cVar2 = sqlite3ExprAffinity(param_2);
    if (cVar2 == 'A') {
      *(undefined4 *)(param_1 + 3) = 1;
    }
    uVar1 = uVar1 + 1;
    *(uint *)(param_1 + 2) = uVar1;
    lVar3 = sqlite3DbReallocOrFree
                      (*(undefined8 *)*param_1,param_1[4],
                       -(ulong)((uVar1 & 0x7fffffff) >> 0x1e) & 0xfffffff800000000 |
                       (ulong)(uVar1 * 2) << 3);
    param_1[4] = lVar3;
    if (lVar3 == 0) {
      *(undefined4 *)(param_1 + 2) = 0;
    }
    else {
      lVar3 = lVar3 + (long)*(int *)(param_1 + 2) * 0x10;
      *(long *)(lVar3 + -0x10) = param_2;
      *(undefined8 *)(lVar3 + -8) = param_3;
    }
  }
  return;
}


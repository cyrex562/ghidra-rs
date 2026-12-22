
void constInsert(undefined8 *param_1,long param_2,undefined8 param_3,long param_4)

{
  int iVar1;
  undefined8 uVar2;
  char cVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  long *plVar7;
  
  if ((*(byte *)(param_2 + 4) & 8) != 0) {
    return;
  }
  cVar3 = sqlite3ExprAffinity(param_3);
  if (cVar3 == '\0') {
    if ((*(byte *)(param_4 + 5) & 2) == 0) {
      lVar4 = sqlite3BinaryCompareCollSeq
                        (*param_1,*(undefined8 *)(param_4 + 0x10),*(undefined8 *)(param_4 + 0x18));
    }
    else {
      lVar4 = sqlite3BinaryCompareCollSeq
                        (*param_1,*(undefined8 *)(param_4 + 0x18),*(undefined8 *)(param_4 + 0x10));
    }
    if ((lVar4 == 0) || (*(code **)(lVar4 + 0x18) == binCollFunc)) {
      iVar1 = *(int *)(param_1 + 2);
      if (0 < iVar1) {
        plVar5 = (long *)param_1[4];
        plVar7 = plVar5 + (long)iVar1 * 2;
        do {
          if ((*(int *)(*plVar5 + 0x2c) == *(int *)(param_2 + 0x2c)) &&
             (*(short *)(*plVar5 + 0x30) == *(short *)(param_2 + 0x30))) {
            return;
          }
          plVar5 = plVar5 + 2;
        } while (plVar5 != plVar7);
      }
      cVar3 = sqlite3ExprAffinity(param_2);
      if (cVar3 == 'A') {
        *(undefined4 *)(param_1 + 3) = 1;
      }
      lVar4 = param_1[4];
      *(int *)(param_1 + 2) = iVar1 + 1;
      uVar2 = *(undefined8 *)*param_1;
      lVar6 = sqlite3DbRealloc(uVar2,lVar4,(long)((iVar1 + 1) * 2) << 3);
      if (lVar6 == 0) {
        if (lVar4 != 0) {
          sqlite3DbFreeNN(uVar2);
        }
        param_1[4] = 0;
        *(undefined4 *)(param_1 + 2) = 0;
      }
      else {
        param_1[4] = lVar6;
        iVar1 = *(int *)(param_1 + 2);
        *(long *)(lVar6 + -0x10 + (long)(iVar1 * 2) * 8) = param_2;
        *(undefined8 *)(lVar6 + -8 + (long)(iVar1 * 2) * 8) = param_3;
      }
    }
  }
  return;
}


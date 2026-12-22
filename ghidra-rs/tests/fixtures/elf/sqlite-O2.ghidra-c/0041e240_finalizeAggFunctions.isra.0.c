
void finalizeAggFunctions_isra_0(long *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined4 uVar5;
  long *plVar6;
  int iVar7;
  
  if (*(int *)(param_2 + 0x38) < 1) {
    return;
  }
  iVar7 = 0;
  plVar6 = *(long **)(param_2 + 0x30);
  do {
    while( true ) {
      uVar5 = 0;
      if (*(undefined4 **)(*plVar6 + 0x20) != (undefined4 *)0x0) {
        uVar5 = **(undefined4 **)(*plVar6 + 0x20);
      }
      lVar3 = plVar6[2];
      iVar1 = (int)param_1[0x13];
      lVar4 = (long)iVar1;
      if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
        *(int *)(param_1 + 0x13) = iVar1 + 1;
        lVar2 = param_1[0x12];
        *(undefined4 *)(lVar2 + 0xc + lVar4 * 0x18) = 0;
        *(undefined8 *)(lVar2 + 0x10 + lVar4 * 0x18) = 0;
        *(undefined4 *)(lVar2 + lVar4 * 0x18) = 0xa3;
        *(ulong *)(lVar2 + 4 + lVar4 * 0x18) = CONCAT44(uVar5,(int)lVar3);
      }
      else {
        growOp3(param_1,0xa3,(int)lVar3,uVar5,0);
      }
      lVar3 = plVar6[1];
      if (*(char *)(*param_1 + 99) == '\0') break;
      if ((*(byte *)(lVar3 + 4) & 0x10) == 0) goto LAB_0041e285;
      sqlite3DbFreeNN();
      iVar7 = iVar7 + 1;
      plVar6 = plVar6 + 4;
      if (*(int *)(param_2 + 0x38) <= iVar7) {
        return;
      }
    }
    lVar4 = (long)(int)param_1[0x13] * 3 + -3;
    lVar2 = param_1[0x12];
    *(undefined1 *)(lVar2 + 1 + lVar4 * 8) = 0xf8;
    *(long *)(lVar2 + 0x10 + lVar4 * 8) = lVar3;
LAB_0041e285:
    iVar7 = iVar7 + 1;
    plVar6 = plVar6 + 4;
    if (*(int *)(param_2 + 0x38) <= iVar7) {
      return;
    }
  } while( true );
}


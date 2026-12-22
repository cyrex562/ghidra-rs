
int * sqlite3SrcListAppend
                (undefined8 *param_1,undefined4 *param_2,undefined8 *param_3,long *param_4)

{
  undefined8 uVar1;
  int *piVar2;
  undefined8 uVar3;
  ulong uVar4;
  int iVar5;
  undefined8 *puVar6;
  byte bVar7;
  
  bVar7 = 0;
  uVar1 = *param_1;
  if (param_2 == (undefined4 *)0x0) {
    piVar2 = (int *)sqlite3DbMallocRawNN(uVar1,0x78);
    if (piVar2 == (int *)0x0) {
      return (int *)0x0;
    }
    piVar2[2] = 0;
    piVar2[3] = 0;
    piVar2[0] = 1;
    piVar2[1] = 1;
    piVar2[0x1c] = 0;
    piVar2[0x1d] = 0;
    puVar6 = (undefined8 *)((ulong)(piVar2 + 4) & 0xfffffffffffffff8);
    for (uVar4 = (ulong)(((int)piVar2 -
                         (int)(undefined8 *)((ulong)(piVar2 + 4) & 0xfffffffffffffff8)) + 0x78U >> 3
                        ); uVar4 != 0; uVar4 = uVar4 - 1) {
      *puVar6 = 0;
      puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
    }
    piVar2[0x12] = -1;
    iVar5 = 0;
  }
  else {
    piVar2 = (int *)sqlite3SrcListEnlarge(param_1,param_2,1,*param_2);
    if (piVar2 == (int *)0x0) {
      sqlite3SrcListDelete(uVar1,param_2);
      return (int *)0x0;
    }
    iVar5 = *piVar2 + -1;
  }
  if ((param_4 == (long *)0x0) || (*param_4 == 0)) {
    uVar3 = 0;
    if (param_3 != (undefined8 *)0x0) {
      uVar3 = sqlite3DbStrNDup(uVar1,*param_3,*(undefined4 *)(param_3 + 1));
      sqlite3Dequote(uVar3);
    }
    *(undefined8 *)(piVar2 + (long)iVar5 * 0x1c + 6) = uVar3;
    (piVar2 + (long)iVar5 * 0x1c + 4)[0] = 0;
    (piVar2 + (long)iVar5 * 0x1c + 4)[1] = 0;
    return piVar2;
  }
  uVar3 = sqlite3DbStrNDup(uVar1,*param_4,(int)param_4[1]);
  sqlite3Dequote();
  *(undefined8 *)(piVar2 + (long)iVar5 * 0x1c + 6) = uVar3;
  uVar3 = 0;
  if (param_3 != (undefined8 *)0x0) {
    uVar3 = sqlite3DbStrNDup(uVar1,*param_3,*(undefined4 *)(param_3 + 1));
    sqlite3Dequote(uVar3);
  }
  *(undefined8 *)(piVar2 + (long)iVar5 * 0x1c + 4) = uVar3;
  return piVar2;
}


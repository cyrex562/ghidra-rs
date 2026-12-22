
void zeroblobFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  int *piVar2;
  int iVar3;
  ulong uVar4;
  
  uVar4 = sqlite3VdbeIntValue(*param_3);
  piVar2 = (int *)*param_1;
  if ((long)uVar4 < 0) {
    uVar4 = 0;
  }
  uVar1 = *(ushort *)(piVar2 + 2);
  if ((ulong)(long)*(int *)(*(long *)(piVar2 + 10) + 0x88) < uVar4) {
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    if ((uVar1 & 1) != 0) {
      sqlite3VdbeMemSetStr(piVar2,"string or blob too big",0xffffffffffffffff,1,0);
      return;
    }
  }
  else {
    if (((uVar1 & 0x2400) != 0) || (piVar2[8] != 0)) {
      vdbeMemClear();
    }
    piVar2[3] = 0;
    *(undefined2 *)(piVar2 + 2) = 0x4010;
    iVar3 = (int)uVar4;
    if (iVar3 < 0) {
      iVar3 = 0;
    }
    *(undefined1 *)((long)piVar2 + 10) = 1;
    piVar2[4] = 0;
    piVar2[5] = 0;
    *piVar2 = iVar3;
  }
  return;
}


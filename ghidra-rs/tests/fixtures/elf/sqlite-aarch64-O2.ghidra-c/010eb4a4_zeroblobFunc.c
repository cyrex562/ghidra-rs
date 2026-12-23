
void zeroblobFunc(undefined8 *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  ulong *puVar2;
  ulong uVar3;
  uint *puVar4;
  uint uVar5;
  
  puVar2 = (ulong *)*param_3;
  uVar1 = (ushort)puVar2[1];
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (((uVar1 & 0x12) == 0) || (puVar2[2] == 0)) {
        uVar3 = 0;
      }
      else {
        uVar3 = memIntValue(puVar2);
      }
    }
    else {
      uVar3 = doubleToInt64(*puVar2);
    }
  }
  else {
    uVar3 = *puVar2;
  }
  puVar4 = (uint *)*param_1;
  uVar3 = uVar3 & ((long)uVar3 >> 0x3f ^ 0xffffffffffffffffU);
  if ((ulong)(long)*(int *)(*(long *)(puVar4 + 10) + 0x88) < uVar3) {
    uVar5 = puVar4[2];
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    if ((uVar5 & 1) != 0) {
      sqlite3VdbeMemSetStr(puVar4,"string or blob too big",0xffffffffffffffff,1,0);
      return;
    }
  }
  else {
    if (((puVar4[2] & 0x2400) != 0) || (puVar4[8] != 0)) {
      vdbeMemClear(puVar4);
    }
    uVar5 = (uint)uVar3;
    puVar4[3] = 0;
    *(undefined2 *)(puVar4 + 2) = 0x4010;
    *puVar4 = uVar5 & ((int)uVar5 >> 0x1f ^ 0xffffffffU);
    *(undefined1 *)((long)puVar4 + 10) = 1;
    puVar4[4] = 0;
    puVar4[5] = 0;
  }
  return;
}



void zeroPage(undefined1 *param_1,uint param_2)

{
  byte bVar1;
  uint uVar2;
  undefined4 uVar3;
  long lVar4;
  long lVar5;
  undefined1 *__s;
  ulong uVar6;
  uint uVar7;
  
  bVar1 = param_1[9];
  uVar6 = (ulong)bVar1;
  lVar4 = *(long *)(param_1 + 0x50);
  lVar5 = *(long *)(param_1 + 0x48);
  __s = (undefined1 *)(lVar4 + uVar6);
  if ((*(byte *)(lVar5 + 0x28) & 0xc) != 0) {
    __s = memset(__s,0,(ulong)(*(int *)(lVar5 + 0x38) - (uint)bVar1));
  }
  *__s = (char)param_2;
  *(undefined1 *)(lVar4 + 7 + uVar6) = 0;
  *(undefined4 *)(lVar4 + 1 + uVar6) = 0;
  uVar7 = bVar1 + 8 + (-(uint)((param_2 & 8) == 0) & 4);
  *(char *)(lVar4 + 5 + uVar6) = (char)((uint)*(undefined4 *)(lVar5 + 0x38) >> 8);
  *(char *)(lVar4 + 6 + uVar6) = (char)*(undefined4 *)(lVar5 + 0x38);
  *(uint *)(param_1 + 0x14) = *(ushort *)(lVar5 + 0x38) - uVar7 & 0xffff;
  decodeFlags(param_1,param_2);
  uVar2 = *(uint *)(lVar5 + 0x38);
  *(short *)(param_1 + 0x12) = (short)uVar7;
  param_1[0xc] = 0;
  *(ulong *)(param_1 + 0x60) = (ulong)uVar7 + lVar4;
  *(ulong *)(param_1 + 0x58) = (ulong)uVar2 + lVar4;
  uVar3 = *(undefined4 *)(lVar5 + 0x34);
  *param_1 = 1;
  *(ulong *)(param_1 + 0x68) = lVar4 + (ulong)(byte)param_1[10];
  *(short *)(param_1 + 0x1a) = (short)uVar3 + -1;
  *(undefined2 *)(param_1 + 0x18) = 0;
  return;
}


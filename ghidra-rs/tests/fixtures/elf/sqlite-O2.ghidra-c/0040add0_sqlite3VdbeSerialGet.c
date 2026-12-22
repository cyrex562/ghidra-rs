
ulong sqlite3VdbeSerialGet(char *param_1,ulong param_2,ulong *param_3)

{
  char cVar1;
  undefined2 uVar2;
  uint uVar3;
  uint uVar4;
  
  switch(param_2 & 0xffffffff) {
  case 0:
  case 0xb:
    *(undefined2 *)(param_3 + 1) = 1;
    return 0;
  case 1:
    cVar1 = *param_1;
    *(undefined2 *)(param_3 + 1) = 4;
    *param_3 = (long)cVar1;
    return param_2 & 0xffffffff;
  case 2:
    uVar4 = (uint)(byte)param_1[1];
    uVar3 = (int)*param_1 << 8;
    break;
  case 3:
    uVar3 = (int)*param_1 << 0x10;
    uVar4 = (uint)(ushort)(*(ushort *)(param_1 + 1) << 8 | *(ushort *)(param_1 + 1) >> 8);
    break;
  case 4:
    uVar3 = (uint)(byte)param_1[1] << 0x10 | (uint)(byte)param_1[2] << 8 | (uint)(byte)param_1[3];
    uVar4 = (int)*param_1 << 0x18;
    break;
  case 5:
    uVar3 = *(uint *)(param_1 + 2);
    *param_3 = CONCAT44((int)CONCAT11(*param_1,param_1[1]),
                        uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                        uVar3 << 0x18);
    *(undefined2 *)(param_3 + 1) = 4;
    return 6;
  case 6:
  case 7:
    serialGet_isra_0();
    return 8;
  case 8:
  case 9:
    *param_3 = (ulong)((uint)param_2 - 8);
    *(undefined2 *)(param_3 + 1) = 4;
    return 0;
  case 10:
    *(undefined4 *)((long)param_3 + 0xc) = 0;
    *(undefined2 *)(param_3 + 1) = 0x4001;
    *(undefined4 *)param_3 = 0;
    return 0;
  default:
    param_3[2] = (ulong)param_1;
    uVar2 = *(undefined2 *)((long)&aFlag_63 + (ulong)((uint)param_2 & 1) * 2);
    uVar3 = ((uint)(param_2 >> 1) & 0x7fffffff) - 6;
    *(uint *)((long)param_3 + 0xc) = uVar3;
    *(undefined2 *)(param_3 + 1) = uVar2;
    return (ulong)uVar3;
  }
  *(undefined2 *)(param_3 + 1) = 4;
  *param_3 = (long)(int)(uVar3 | uVar4);
  return param_2 & 0xffffffff;
}


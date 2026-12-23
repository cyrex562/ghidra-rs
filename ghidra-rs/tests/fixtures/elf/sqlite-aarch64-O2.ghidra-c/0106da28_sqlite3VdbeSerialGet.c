
uint sqlite3VdbeSerialGet(byte *param_1,uint param_2,ulong *param_3)

{
  undefined2 uVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  undefined2 uVar7;
  uint uVar8;
  ulong uVar9;
  ulong uVar10;
  
  switch(param_2) {
  case 0:
  case 0xb:
    *(undefined2 *)(param_3 + 1) = 1;
    return 0;
  case 1:
    uVar9 = (ulong)(char)*param_1;
    uVar6 = 1;
    break;
  case 2:
    uVar6 = 2;
    uVar9 = (ulong)CONCAT11(*param_1,param_1[1]);
    break;
  case 3:
    bVar4 = *param_1;
    bVar2 = param_1[1];
    bVar3 = param_1[2];
    *(undefined2 *)(param_3 + 1) = 4;
    *param_3 = (long)(char)bVar4 << 0x10 | (ulong)bVar2 << 8 | (ulong)bVar3;
    return 3;
  case 4:
    bVar5 = *param_1;
    bVar2 = param_1[1];
    bVar3 = param_1[2];
    bVar4 = param_1[3];
    *(undefined2 *)(param_3 + 1) = 4;
    *param_3 = (long)(char)bVar5 << 0x18 | (ulong)bVar2 << 0x10 | (ulong)bVar3 << 8 | (ulong)bVar4;
    return 4;
  case 5:
    uVar6 = 6;
    uVar8 = (*(uint *)(param_1 + 2) & 0xff00ff00) >> 8 | (*(uint *)(param_1 + 2) & 0xff00ff) << 8;
    uVar9 = CONCAT44((int)CONCAT11(*param_1,param_1[1]),uVar8 >> 0x10 | uVar8 << 0x10);
    break;
  case 6:
  case 7:
    uVar8 = (uint)*param_1 << 0x18 | (uint)param_1[1] << 0x10;
    uVar10 = (ulong)param_1[4] << 0x18 | (ulong)param_1[5] << 0x10;
    bVar2 = param_1[7];
    bVar3 = param_1[6];
    uVar9 = (ulong)(uVar8 | (uint)(*(ushort *)(param_1 + 2) >> 8) |
                            (*(ushort *)(param_1 + 2) & 0xff00ff) << 8) << 0x20;
    *param_3 = uVar10 | uVar9 | (ulong)bVar2 | (ulong)bVar3 << 8;
    uVar7 = 8;
    if ((((uVar10 != 0 || (uVar9 & 0xfffffffffffff) != 0) || (ulong)bVar2 != 0) || (ulong)bVar3 != 0
        ) && (~uVar8 & 0x7ff00000) == 0) {
      uVar7 = 1;
    }
    uVar1 = 4;
    if (param_2 != 6) {
      uVar1 = uVar7;
    }
    *(undefined2 *)(param_3 + 1) = uVar1;
    return 8;
  case 8:
  case 9:
    *param_3 = (ulong)(param_2 - 8);
    *(undefined2 *)(param_3 + 1) = 4;
    return 0;
  case 10:
    *(undefined4 *)((long)param_3 + 0xc) = 0;
    *(undefined2 *)(param_3 + 1) = 0x4001;
    *(undefined4 *)param_3 = 0;
    return 0;
  default:
    param_3[2] = (ulong)param_1;
    uVar8 = param_2 - 0xc >> 1;
    uVar7 = *(undefined2 *)((long)&sqlite3VdbeSerialGet_aFlag + (ulong)(param_2 & 1) * 2);
    *(uint *)((long)param_3 + 0xc) = uVar8;
    *(undefined2 *)(param_3 + 1) = uVar7;
    return uVar8;
  }
  *(undefined2 *)(param_3 + 1) = 4;
  *param_3 = uVar9;
  return uVar6;
}


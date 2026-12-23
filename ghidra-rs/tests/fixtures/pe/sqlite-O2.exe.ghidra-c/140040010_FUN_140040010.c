
uint FUN_140040010(byte *param_1,uint param_2,ulonglong *param_3)

{
  uint uVar1;
  undefined2 uVar2;
  ulonglong uVar3;
  
  switch(param_2) {
  case 0:
  case 0xb:
    *(undefined2 *)(param_3 + 1) = 1;
    break;
  case 1:
    *param_3 = (longlong)(char)*param_1;
    *(undefined2 *)(param_3 + 1) = 4;
    return 1;
  case 2:
    *param_3 = (longlong)CONCAT11(*param_1,param_1[1]);
    *(undefined2 *)(param_3 + 1) = 4;
    return 2;
  case 3:
    *param_3 = (ulonglong)param_1[2] | (ulonglong)param_1[1] << 8 | (longlong)(char)*param_1 << 0x10
    ;
    *(undefined2 *)(param_3 + 1) = 4;
    return 3;
  case 4:
    *param_3 = (ulonglong)param_1[3] |
               (ulonglong)param_1[2] << 8 |
               (ulonglong)param_1[1] << 0x10 | (longlong)(char)*param_1 << 0x18;
    *(undefined2 *)(param_3 + 1) = 4;
    return 4;
  case 5:
    uVar1 = *(uint *)(param_1 + 2);
    *param_3 = CONCAT44((int)CONCAT11(*param_1,param_1[1]),
                        uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                        uVar1 << 0x18);
    *(undefined2 *)(param_3 + 1) = 4;
    return 6;
  case 6:
  case 7:
    uVar1 = (uint)param_1[1] << 0x10 | (uint)*param_1 << 0x18;
    uVar3 = CONCAT44((ushort)(*(ushort *)(param_1 + 2) << 8 | *(ushort *)(param_1 + 2) >> 8) | uVar1
                     ,(uint)param_1[5] << 0x10 | (uint)param_1[4] << 0x18);
    uVar2 = 4;
    if (param_2 != 6) {
      uVar2 = 1;
      if (((uVar3 & 0xfffffffffffff) == 0 && (ulonglong)param_1[7] == 0) &&
          (ulonglong)param_1[6] == 0) {
        uVar2 = 8;
      }
      if ((~uVar1 & 0x7ff00000) != 0) {
        uVar2 = 8;
      }
    }
    *param_3 = uVar3 | param_1[7] | (ulonglong)param_1[6] << 8;
    *(undefined2 *)(param_3 + 1) = uVar2;
    return 8;
  case 8:
  case 9:
    *param_3 = (ulonglong)(param_2 - 8);
    *(undefined2 *)(param_3 + 1) = 4;
    break;
  case 10:
    *(undefined2 *)(param_3 + 1) = 0x4001;
    *(undefined4 *)((longlong)param_3 + 0xc) = 0;
    *(undefined4 *)param_3 = 0;
    break;
  default:
    param_3[2] = (ulonglong)param_1;
    uVar1 = param_2 - 0xc >> 1;
    *(uint *)((longlong)param_3 + 0xc) = uVar1;
    *(undefined2 *)(param_3 + 1) = *(undefined2 *)(&DAT_1400ff620 + (ulonglong)(param_2 & 1) * 2);
    return uVar1;
  }
  return 0;
}


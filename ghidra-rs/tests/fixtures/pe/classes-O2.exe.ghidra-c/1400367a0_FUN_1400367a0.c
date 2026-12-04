
undefined8 * FUN_1400367a0(undefined8 *param_1,byte *param_2,longlong *param_3)

{
  uint uVar1;
  ushort uVar2;
  undefined1 auVar3 [8];
  undefined1 local_1c [8];
  short local_14 [2];
  
  uVar1 = FUN_14004fbe0(param_2,param_3,(uint *)&DAT_14006f070,(uint *)local_14,
                        (undefined1 (*) [16])local_1c);
  auVar3 = (undefined1  [8])0x0;
  uVar2 = 0;
  switch(uVar1 & 7) {
  default:
    uVar2 = 0;
    break;
  case 1:
  case 5:
    uVar2 = local_14[0] + 0x403e;
  case 2:
    auVar3 = local_1c;
    goto joined_r0x00014003683e;
  case 3:
    uVar2 = 0x7fff;
    auVar3 = (undefined1  [8])0x8000000000000000;
joined_r0x00014003683e:
    if ((uVar1 & 8) == 0) goto LAB_14003681c;
    goto LAB_140036816;
  case 4:
    auVar3 = (undefined1  [8])DAT_14006f108;
    uVar2 = DAT_14006f110;
  }
  if ((uVar1 & 8) != 0) {
LAB_140036816:
    uVar2 = uVar2 | 0x8000;
  }
LAB_14003681c:
  *param_1 = auVar3;
  *(ushort *)(param_1 + 1) = uVar2;
  return param_1;
}


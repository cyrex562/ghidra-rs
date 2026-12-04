
undefined8 * FUN_1400391f0(undefined8 *param_1,byte *param_2,longlong *param_3)

{
  uint uVar1;
  ushort uVar2;
  undefined1 auVar3 [8];
  undefined1 local_1c [8];
  short local_14 [2];
  
  uVar1 = FUN_140052630(param_2,param_3,(uint *)&DAT_140072070,(uint *)local_14,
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
    goto joined_r0x00014003928e;
  case 3:
    uVar2 = 0x7fff;
    auVar3 = (undefined1  [8])0x8000000000000000;
joined_r0x00014003928e:
    if ((uVar1 & 8) == 0) goto LAB_14003926c;
    goto LAB_140039266;
  case 4:
    auVar3 = (undefined1  [8])DAT_140072108;
    uVar2 = DAT_140072110;
  }
  if ((uVar1 & 8) != 0) {
LAB_140039266:
    uVar2 = uVar2 | 0x8000;
  }
LAB_14003926c:
  *param_1 = auVar3;
  *(ushort *)(param_1 + 1) = uVar2;
  return param_1;
}


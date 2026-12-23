
void FUN_1400c4c60(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  double dVar2;
  uint uVar3;
  longlong lVar4;
  undefined8 *puVar5;
  
  pdVar1 = (double *)*param_3;
  dVar2 = pdVar1[1];
  if (((ulonglong)dVar2 & 0x24) == 0) {
    if (((ulonglong)dVar2 & 8) != 0) {
      lVar4 = FUN_140034140(*pdVar1);
      uVar3 = (uint)lVar4;
      goto joined_r0x0001400c4cb0;
    }
    if ((((ulonglong)dVar2 & 0x12) != 0) && (pdVar1[2] != 0.0)) {
      lVar4 = FUN_140034180((longlong)pdVar1);
      uVar3 = (uint)lVar4;
      goto joined_r0x0001400c4cb0;
    }
    uVar3 = 0;
  }
  else {
    uVar3 = *(uint *)pdVar1;
joined_r0x0001400c4cb0:
    if (0x24 < uVar3) {
      puVar5 = (undefined8 *)0x0;
      goto LAB_1400c4cc5;
    }
  }
  puVar5 = (undefined8 *)(&PTR_s_ATOMIC_INTRINSICS_1_140108920)[uVar3];
LAB_1400c4cc5:
  FUN_14000d700(param_1,puVar5,-1,'\x01',(undefined *)0x0);
  return;
}


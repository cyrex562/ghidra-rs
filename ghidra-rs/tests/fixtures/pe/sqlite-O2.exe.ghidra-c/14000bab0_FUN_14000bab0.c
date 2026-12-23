
ulonglong FUN_14000bab0(uint *param_1,uint param_2,undefined8 param_3,longlong *param_4)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  undefined4 extraout_var_01;
  undefined8 uVar7;
  
  lVar1 = *(longlong *)(param_1 + 2);
  *(ushort *)(lVar1 + 0x28) =
       (ushort)(param_2 == 1) << 5 | (ushort)*(undefined4 *)(lVar1 + 0x28) & 0xffdf;
  uVar6 = FUN_14000ae00(param_1,0,(uint *)0x0,param_4);
  if (((int)uVar6 != 0) ||
     ((lVar2 = *(longlong *)(*(longlong *)(lVar1 + 0x18) + 0x50), param_2 == *(byte *)(lVar2 + 0x12)
      && (uVar6 = 0, param_2 == *(byte *)(lVar2 + 0x13))))) goto LAB_14000bb7d;
  uVar7 = 0;
  uVar6 = FUN_14000ae00(param_1,2,(uint *)0x0,param_4);
  if ((int)uVar6 != 0) goto LAB_14000bb7d;
  lVar3 = *(longlong *)(*(longlong *)(lVar1 + 0x18) + 0x70);
  lVar4 = *(longlong *)(lVar3 + 0x28);
  if (((*(byte *)(lVar3 + 0x34) & 4) == 0) || (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar3 + 0x30))) {
    uVar6 = (ulonglong)*(uint *)(lVar4 + 0x30);
    if (*(uint *)(lVar4 + 0x30) != 0) goto LAB_14000bb7d;
    if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
      uVar5 = FUN_14002c000(lVar3);
      uVar6 = CONCAT44(extraout_var,uVar5);
    }
    else {
      uVar5 = FUN_14002c390(lVar3,lVar4,uVar7,param_4);
      uVar6 = CONCAT44(extraout_var_01,uVar5);
    }
LAB_14000bb6f:
    if ((int)uVar6 != 0) goto LAB_14000bb7d;
  }
  else if (*(int *)(lVar4 + 0x80) != 0) {
    uVar5 = FUN_1400225b0(lVar3);
    uVar6 = CONCAT44(extraout_var_00,uVar5);
    goto LAB_14000bb6f;
  }
  *(char *)(lVar2 + 0x12) = (char)param_2;
  *(char *)(lVar2 + 0x13) = (char)param_2;
  uVar6 = 0;
LAB_14000bb7d:
  *(byte *)(lVar1 + 0x28) = *(byte *)(lVar1 + 0x28) & 0xdf;
  return uVar6;
}


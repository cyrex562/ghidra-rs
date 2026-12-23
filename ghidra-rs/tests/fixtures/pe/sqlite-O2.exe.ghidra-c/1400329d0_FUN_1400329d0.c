
ulonglong FUN_1400329d0(longlong *param_1,ulonglong param_2,ulonglong param_3,longlong *param_4)

{
  longlong *plVar1;
  uint uVar2;
  undefined4 extraout_var;
  ulonglong uVar3;
  undefined4 extraout_var_00;
  int iVar4;
  
  uVar3 = 0;
  if ((param_1 != (longlong *)0x0) && ((char)param_1[2] == '\x02')) {
    plVar1 = (longlong *)param_1[1];
    plVar1[1] = *param_1;
    if (((int)param_2 == 2) && ((byte *)plVar1[2] != (byte *)0x0)) {
      param_2 = param_2 & 0xffffffff;
      uVar2 = FUN_14002cfc0((byte *)plVar1[2],0,(byte *)0x0);
      param_3 = param_3 & 0xffffffff;
      if (uVar2 != 0) {
        return CONCAT44(extraout_var,uVar2);
      }
    }
    iVar4 = (int)param_3;
    uVar3 = FUN_140026f50(*plVar1,(int)param_2,iVar4);
    if ((int)uVar3 == 0) {
      if ((iVar4 < 0) && ((*(byte *)(plVar1 + 5) & 0x10) != 0)) {
        *(undefined4 *)(plVar1 + 8) = 0;
      }
      uVar2 = FUN_14002ada0((longlong)plVar1,param_2,param_3,param_4);
      uVar3 = CONCAT44(extraout_var_00,uVar2);
      uVar2 = *(uint *)(*(longlong *)(plVar1[3] + 0x50) + 0x1c);
      uVar2 = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
      if (uVar2 == 0) {
        uVar2 = *(uint *)(*plVar1 + 0x20);
      }
      *(uint *)(plVar1 + 8) = uVar2;
    }
  }
  return uVar3;
}


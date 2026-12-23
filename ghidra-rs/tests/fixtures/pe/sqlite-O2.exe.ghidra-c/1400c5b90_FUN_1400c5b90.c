
void FUN_1400c5b90(longlong *param_1,int param_2,undefined8 *param_3)

{
  ulonglong *puVar1;
  longlong lVar2;
  uint uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  longlong local_48;
  undefined8 *local_40;
  undefined4 local_38;
  int local_34;
  uint local_30;
  ushort local_2c;
  
  if ((0 < param_2) && (puVar1 = (ulonglong *)*param_3, puVar1 != (ulonglong *)0x0)) {
    lVar2 = *(longlong *)(*param_1 + 0x28);
    if (((~(uint)puVar1[1] & 0x202) == 0) && (*(char *)((longlong)puVar1 + 10) == '\x01')) {
      uVar4 = puVar1[2];
    }
    else {
      if (((uint)puVar1[1] & 1) != 0) {
        return;
      }
      uVar4 = FUN_140033110(puVar1,1);
    }
    if (uVar4 != 0) {
      local_34 = *(int *)(lVar2 + 0x88);
      local_40 = (undefined8 *)0x0;
      local_38 = 0;
      local_30 = 0;
      local_2c = 0x200;
      local_48 = lVar2;
      FUN_1400058e0();
      uVar3 = local_30;
      if (((local_40 == (undefined8 *)0x0) ||
          (*(undefined1 *)((longlong)local_40 + (ulonglong)local_30) = 0, local_34 == 0)) ||
         ((local_2c & 0x400) != 0)) {
        puVar5 = local_40;
      }
      else {
        puVar5 = FUN_14001d270(&local_48);
      }
      FUN_14000d700(param_1,puVar5,uVar3,'\x01',FUN_14000e210);
    }
  }
  return;
}


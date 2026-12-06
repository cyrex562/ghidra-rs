
undefined4 FUN_140001760(undefined4 param_1)

{
  ulonglong uVar1;
  byte bVar2;
  undefined8 in_RAX;
  undefined8 local_10;
  
  local_10._5_3_ = (undefined3)((ulonglong)in_RAX >> 0x28);
  local_10 = CONCAT35(local_10._5_3_,CONCAT14((char)param_1,param_1)) & 0xffffff07ffffffff;
  uVar1 = local_10;
  bVar2 = local_10._4_1_ | ((byte)((uint)local_10 >> 3) & 1) << 3;
  local_10._0_5_ = CONCAT14(bVar2 | (char)((uint)local_10 >> 4) << 4,(uint)local_10);
  local_10 = CONCAT26((short)(uVar1 >> 8),(undefined6)local_10);
  return local_10._4_4_;
}


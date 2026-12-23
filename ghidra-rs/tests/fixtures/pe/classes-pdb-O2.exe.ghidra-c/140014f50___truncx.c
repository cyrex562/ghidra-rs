
undefined1 __cdecl __truncx(float10 *param_1,float10 *param_2)

{
  ushort uVar1;
  ulonglong uVar2;
  byte bVar3;
  ulonglong uVar4;
  float16 *in_R8;
  ulonglong uVar5;
  bool bVar6;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dd;
  undefined1 local_d8 [16];
  float10 local_c8;
  ulonglong local_b8;
  ulonglong uStack_b0;
  float16 local_a8;
  undefined8 local_98;
  undefined8 uStack_90;
  ulonglong local_78;
  ulonglong uStack_70;
  float16 local_68;
  undefined1 *local_50;
  undefined1 **local_48;
  float10 local_3c;
  
  local_68._0_10_ = *param_2;
  local_3c = local_68._0_10_;
  __extendxftf2(&local_68,param_2);
  uVar1 = (ushort)((uint)extraout_XMM0_Dd >> 0x10) & 0x7fff;
  if (uVar1 < 0x406f) {
    bVar3 = 1;
    if (0x3ffe < uVar1) {
      bVar3 = (char)uVar1 + 0x11;
    }
    uVar2 = 0xffffffffffffffff >> (bVar3 & 0x3f);
    bVar6 = (bVar3 & 0x40) != 0;
    uVar4 = 0xffffffffffffffff;
    if (bVar6) {
      uVar4 = uVar2;
    }
    uVar5 = 0;
    if (!bVar6) {
      uVar5 = uVar2;
    }
    if ((uVar4 & CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da)) != 0 ||
        (uVar5 & CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc)) != 0) {
      local_98 = 0;
      uStack_90 = 0x4077000000000000;
      __addtf3(&local_a8,(float16 *)&local_98,in_R8);
      local_50 = local_d8;
      local_48 = &local_50;
      local_b8 = ~uVar4 & CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da);
      uStack_b0 = ~uVar5 & CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
      local_78 = local_b8;
      uStack_70 = uStack_b0;
      __trunctfxf2(&local_c8,(float16 *)&local_b8);
      local_3c = local_c8;
    }
  }
  *param_1 = local_3c;
  return (char)param_1;
}


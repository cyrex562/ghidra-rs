
float16 * __cdecl cosq(float16 *__return_storage_ptr__,float16 *param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  float16 *pfVar5;
  compiler_rt_comparef_Order cVar6;
  ushort uVar7;
  float16 *in_R8;
  int in_R9D;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  undefined4 local_148;
  undefined4 uStack_144;
  undefined4 uStack_140;
  undefined4 uStack_13c;
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  uint uStack_10c;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  uint uStack_5c;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  uint uStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 uStack_30;
  uint uStack_2c;
  
  uVar1 = *(undefined4 *)__return_storage_ptr__;
  uVar2 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uVar3 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uVar4 = *(uint *)((longlong)__return_storage_ptr__ + 0xc);
  uStack_13c._2_2_ = (ushort)(uVar4 >> 0x10);
  uVar7 = uStack_13c._2_2_ & 0x7fff;
  local_148 = uVar1;
  uStack_144 = uVar2;
  uStack_140 = uVar3;
  uStack_13c = uVar4;
  if (uVar7 == 0x7fff) {
    local_48 = uVar1;
    uStack_44 = uVar2;
    uStack_40 = uVar3;
    uStack_3c = uVar4;
    local_38 = uVar1;
    uStack_34 = uVar2;
    uStack_30 = uVar3;
    uStack_2c = uVar4;
    pfVar5 = __subtf3((float16 *)&local_48,(float16 *)&local_38,in_R8);
  }
  else {
    uStack_12c = uVar4 & 0x7fffffff;
    local_128 = 0x8469898cc51701b8;
    uStack_120 = 0x3ffe921fb54442d1;
    local_138 = uVar1;
    uStack_134 = uVar2;
    uStack_130 = uVar3;
    cVar6 = __cmptf2((float16 *)&local_138,(float16 *)&local_128);
    if ((int)cVar6 < 0) {
      if (uVar7 < 0x3f8f) {
        local_58 = 0;
        uStack_50 = 0x3fff000000000000;
        local_68 = uVar1;
        uStack_64 = uVar2;
        uStack_60 = uVar3;
        uStack_5c = uVar4;
        pfVar5 = __addtf3((float16 *)&local_68,(float16 *)&local_58,in_R8);
      }
      else {
        local_78 = 0;
        uStack_70 = 0;
        local_88 = uVar1;
        uStack_84 = uVar2;
        uStack_80 = uVar3;
        uStack_7c = uVar4;
        pfVar5 = cosq((float16 *)&local_88,(float16 *)&local_78,in_R8);
      }
    }
    else {
      local_118 = uVar1;
      uStack_114 = uVar2;
      uStack_110 = uVar3;
      uStack_10c = uVar4;
      uVar4 = rem_pio2l__func_47((float16 *)&local_118,(float16 (*) [2])&local_168);
      switch(uVar4 & 3) {
      case 0:
        local_98 = local_158;
        uStack_90 = uStack_150;
        local_a8 = local_168;
        uStack_a0 = uStack_160;
        pfVar5 = cosq((float16 *)&local_a8,(float16 *)&local_98,in_R8);
        break;
      case 1:
        local_b8 = local_158;
        uStack_b0 = uStack_150;
        local_c8 = local_168;
        uStack_c0 = uStack_160;
        pfVar5 = sinq((float16 *)&local_c8,(float16 *)&local_b8,(float16 *)0x1,in_R9D);
        break;
      case 2:
        local_d8 = local_158;
        uStack_d0 = uStack_150;
        local_e8 = local_168;
        uStack_e0 = uStack_160;
        pfVar5 = cosq((float16 *)&local_e8,(float16 *)&local_d8,in_R8);
        break;
      case 3:
        local_f8 = local_158;
        uStack_f0 = uStack_150;
        local_108 = local_168;
        uStack_100 = uStack_160;
        pfVar5 = sinq((float16 *)&local_108,(float16 *)&local_f8,(float16 *)0x1,in_R9D);
      }
    }
  }
  return pfVar5;
}


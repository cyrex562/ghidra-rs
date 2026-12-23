
float16 * __cdecl tanq(float16 *__return_storage_ptr__,float16 *param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  float16 *pfVar5;
  compiler_rt_comparef_Order cVar6;
  float16 *pfVar7;
  float16 *in_R8;
  float16 *pfVar8;
  int in_R9D;
  ushort uStack_13a;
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
  float16 local_108;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  uint uStack_dc;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  uint uStack_6c;
  float16 local_68;
  undefined8 local_58;
  undefined8 uStack_50;
  float16 local_48 [3];
  
  pfVar5 = (float16 *)&local_e8;
  uVar1 = *(undefined4 *)__return_storage_ptr__;
  uVar2 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uVar3 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uVar4 = *(uint *)((longlong)__return_storage_ptr__ + 0xc);
  uStack_13a = (ushort)(uVar4 >> 0x10);
  if ((uStack_13a & 0x7fff) == 0x7fff) {
    local_88 = uVar1;
    uStack_84 = uVar2;
    uStack_80 = uVar3;
    uStack_7c = uVar4;
    local_78 = uVar1;
    uStack_74 = uVar2;
    uStack_70 = uVar3;
    uStack_6c = uVar4;
    pfVar5 = __subtf3((float16 *)&local_88,(float16 *)&local_78,in_R8);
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
      if ((uStack_13a & 0x7fff) < 0x3fc7) {
        local_b8 = 0;
        uStack_b0 = 0x3f87000000000000;
        local_c8 = uVar1;
        uStack_c4 = uVar2;
        uStack_c0 = uVar3;
        uStack_bc = uVar4;
        __multf3((float16 *)&local_c8,(float16 *)&local_b8,in_R8);
        local_98 = 0;
        uStack_90 = 0x4077000000000000;
        local_a8 = uVar1;
        uStack_a4 = uVar2;
        uStack_a0 = uVar3;
        uStack_9c = uVar4;
        __addtf3((float16 *)&local_a8,(float16 *)&local_98,in_R8);
        return local_48;
      }
      local_d8 = 0;
      uStack_d0 = 0;
      pfVar7 = (float16 *)&local_d8;
      pfVar8 = (float16 *)0x0;
      local_e8 = uVar1;
      uStack_e4 = uVar2;
      uStack_e0 = uVar3;
      uStack_dc = uVar4;
    }
    else {
      local_118 = uVar1;
      uStack_114 = uVar2;
      uStack_110 = uVar3;
      uStack_10c = uVar4;
      uVar4 = rem_pio2l__func_47((float16 *)&local_118,(float16 (*) [2])&local_68);
      local_f8 = local_58;
      uStack_f0 = uStack_50;
      pfVar5 = &local_108;
      pfVar7 = (float16 *)&local_f8;
      pfVar8 = (float16 *)(ulonglong)(uVar4 & 1);
    }
    pfVar5 = tanq(pfVar5,pfVar7,pfVar8,in_R9D);
  }
  return pfVar5;
}


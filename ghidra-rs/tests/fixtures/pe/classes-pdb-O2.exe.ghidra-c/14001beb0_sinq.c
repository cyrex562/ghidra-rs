
float16 * __cdecl sinq(float16 *__return_storage_ptr__,float16 *param_1)

{
  uint uVar1;
  float16 *pfVar2;
  compiler_rt_comparef_Order cVar3;
  float16 *in_R8;
  int in_R9D;
  ushort uStack_19a;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  float16 local_168;
  undefined8 local_158;
  undefined8 uStack_150;
  float16 local_148;
  undefined8 local_138;
  undefined8 uStack_130;
  float16 local_128;
  undefined8 local_118;
  undefined8 uStack_110;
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
  
  local_178 = *(undefined4 *)__return_storage_ptr__;
  uStack_174 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uStack_170 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uStack_16c = *(uint *)((longlong)__return_storage_ptr__ + 0xc);
  uStack_19a = (ushort)(uStack_16c >> 0x10);
  if ((uStack_19a & 0x7fff) == 0x7fff) {
    local_88 = local_178;
    uStack_84 = uStack_174;
    uStack_80 = uStack_170;
    uStack_7c = uStack_16c;
    local_78 = local_178;
    uStack_74 = uStack_174;
    uStack_70 = uStack_170;
    uStack_6c = uStack_16c;
    pfVar2 = __subtf3((float16 *)&local_88,(float16 *)&local_78,in_R8);
  }
  else {
    uStack_18c = uStack_16c & 0x7fffffff;
    local_188 = 0x8469898cc51701b8;
    uStack_180 = 0x3ffe921fb54442d1;
    local_198 = local_178;
    uStack_194 = uStack_174;
    uStack_190 = uStack_170;
    cVar3 = __cmptf2((float16 *)&local_198,(float16 *)&local_188);
    if ((int)cVar3 < 0) {
      if ((uStack_19a & 0x7fff) < 0x3fc7) {
        local_b8 = 0;
        uStack_b0 = 0x3f87000000000000;
        local_c8 = local_178;
        uStack_c4 = uStack_174;
        uStack_c0 = uStack_170;
        uStack_bc = uStack_16c;
        __multf3((float16 *)&local_c8,(float16 *)&local_b8,in_R8);
        local_98 = 0;
        uStack_90 = 0x4077000000000000;
        local_a8 = local_178;
        uStack_a4 = uStack_174;
        uStack_a0 = uStack_170;
        uStack_9c = uStack_16c;
        __addtf3((float16 *)&local_a8,(float16 *)&local_98,in_R8);
        pfVar2 = local_48;
      }
      else {
        local_d8 = 0;
        uStack_d0 = 0;
        local_e8 = local_178;
        uStack_e4 = uStack_174;
        uStack_e0 = uStack_170;
        uStack_dc = uStack_16c;
        pfVar2 = sinq((float16 *)&local_e8,(float16 *)&local_d8,(float16 *)0x0,in_R9D);
      }
    }
    else {
      uVar1 = rem_pio2l__func_47((float16 *)&local_178,(float16 (*) [2])&local_68);
      switch(uVar1 & 3) {
      case 0:
        local_f8 = local_58;
        uStack_f0 = uStack_50;
        pfVar2 = sinq(&local_108,(float16 *)&local_f8,(float16 *)0x1,in_R9D);
        break;
      case 1:
        local_118 = local_58;
        uStack_110 = uStack_50;
        pfVar2 = cosq(&local_128,(float16 *)&local_118,in_R8);
        break;
      case 2:
        local_138 = local_58;
        uStack_130 = uStack_50;
        pfVar2 = sinq(&local_148,(float16 *)&local_138,(float16 *)0x1,in_R9D);
        break;
      case 3:
        local_158 = local_58;
        uStack_150 = uStack_50;
        pfVar2 = cosq(&local_168,(float16 *)&local_158,in_R8);
      }
    }
  }
  return pfVar2;
}


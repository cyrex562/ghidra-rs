
float16 * __cdecl round_f128(float16 *__return_storage_ptr__,float16 *param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  float16 *in_RAX;
  compiler_rt_comparef_Order cVar5;
  float16 *pfVar6;
  float16 *pfVar7;
  ushort uVar8;
  float16 *in_R8;
  uint uVar9;
  undefined1 local_1a8 [16];
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  undefined4 local_188;
  undefined4 uStack_184;
  undefined4 uStack_180;
  uint uStack_17c;
  undefined8 local_178;
  undefined8 uStack_170;
  float16 local_168;
  undefined8 local_158;
  undefined8 uStack_150;
  float16 local_148;
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  float16 local_128;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 uStack_100;
  uint uStack_fc;
  float16 local_f8;
  float16 local_e8;
  undefined8 local_d8;
  undefined8 uStack_d0;
  float16 local_c8;
  undefined8 local_b8;
  undefined8 uStack_b0;
  float16 local_a8;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  float16 local_78;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  uint uStack_5c;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined1 *local_48;
  undefined1 **local_40;
  
  uVar1 = *(undefined4 *)__return_storage_ptr__;
  uVar2 = *(undefined4 *)((longlong)__return_storage_ptr__ + 4);
  uVar3 = *(undefined4 *)((longlong)__return_storage_ptr__ + 8);
  uVar4 = *(uint *)((longlong)__return_storage_ptr__ + 0xc);
  uVar8 = (ushort)((ulonglong)*(undefined8 *)((longlong)__return_storage_ptr__ + 8) >> 0x30) &
          0x7fff;
  if (uVar8 < 0x406f) {
    uVar9 = uVar4 & 0x7fffffff;
    local_178 = 0;
    uStack_170 = 0x406f000000000000;
    local_198 = uVar1;
    uStack_194 = uVar2;
    uStack_190 = uVar3;
    uStack_18c = uVar4;
    local_188 = uVar1;
    uStack_184 = uVar2;
    uStack_180 = uVar3;
    uStack_17c = uVar9;
    __addtf3((float16 *)&local_188,(float16 *)&local_178,in_R8);
    if (uVar8 < 0x3ffe) {
      local_48 = local_1a8;
      local_40 = &local_48;
      local_58 = 0;
      uStack_50 = 0;
      local_68 = uVar1;
      uStack_64 = uVar2;
      uStack_60 = uVar3;
      uStack_5c = uVar4;
      in_RAX = __multf3((float16 *)&local_68,(float16 *)&local_58,in_R8);
    }
    else {
      local_118 = 0;
      uStack_110 = 0xc06f000000000000;
      __addtf3(&local_128,(float16 *)&local_118,in_R8);
      local_138 = uVar1;
      uStack_134 = uVar2;
      uStack_130 = uVar3;
      uStack_12c = uVar9;
      __subtf3(&local_148,(float16 *)&local_138,in_R8);
      local_158 = 0;
      uStack_150 = 0x3ffe000000000000;
      cVar5 = __getf2(&local_168,(float16 *)&local_158);
      if ((int)cVar5 < 1) {
        local_d8 = 0;
        uStack_d0 = 0xbffe000000000000;
        cVar5 = __cmptf2(&local_e8,(float16 *)&local_d8);
        local_108 = uVar1;
        uStack_104 = uVar2;
        uStack_100 = uVar3;
        uStack_fc = uVar9;
        pfVar6 = __addtf3((float16 *)&local_108,&local_f8,in_R8);
        if (0 < (int)cVar5) {
          return pfVar6;
        }
        local_b8 = 0;
        uStack_b0 = 0x3fff000000000000;
        pfVar6 = &local_c8;
        pfVar7 = (float16 *)&local_b8;
      }
      else {
        local_88 = uVar1;
        uStack_84 = uVar2;
        uStack_80 = uVar3;
        uStack_7c = uVar9;
        __addtf3((float16 *)&local_88,&local_78,in_R8);
        local_98 = 0;
        uStack_90 = 0xbfff000000000000;
        pfVar6 = &local_a8;
        pfVar7 = (float16 *)&local_98;
      }
      in_RAX = __addtf3(pfVar6,pfVar7,in_R8);
    }
  }
  return in_RAX;
}


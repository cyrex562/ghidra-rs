
float16 * __cdecl floorq(float16 *__return_storage_ptr__,float16 *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  compiler_rt_comparef_Order cVar3;
  float16 *pfVar4;
  ushort uVar5;
  float16 *in_R8;
  bool bVar6;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  float16 local_178;
  undefined8 local_168;
  undefined8 uStack_160;
  float16 local_158;
  undefined8 local_148;
  undefined8 uStack_140;
  float16 local_138;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  float16 local_c8;
  float16 local_b8;
  undefined8 local_a8;
  undefined8 uStack_a0;
  float16 local_98;
  undefined8 local_88;
  undefined8 uStack_80;
  float16 local_78 [5];
  
  uVar1 = *(undefined8 *)__return_storage_ptr__;
  uVar2 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  uVar5 = (ushort)((ulonglong)uVar2 >> 0x30) & 0x7fff;
  local_188 = 0;
  uStack_180 = 0;
  local_198 = uVar1;
  uStack_190 = uVar2;
  cVar3 = __cmptf2((float16 *)&local_198,(float16 *)&local_188);
  bVar6 = (int)cVar3 == 0;
  pfVar4 = (float16 *)CONCAT71((int7)((ulonglong)cVar3 >> 8),bVar6 || 0x406e < uVar5);
  if (!bVar6 && 0x406e >= uVar5) {
    local_108 = 0;
    uStack_100 = 0x406f000000000000;
    local_118 = uVar1;
    uStack_110 = uVar2;
    __addtf3((float16 *)&local_118,(float16 *)&local_108,in_R8);
    local_148 = 0;
    uStack_140 = 0xc06f000000000000;
    __addtf3(&local_158,(float16 *)&local_148,in_R8);
    local_e8 = 0;
    uStack_e0 = 0xc06f000000000000;
    local_f8 = uVar1;
    uStack_f0 = uVar2;
    __addtf3((float16 *)&local_f8,(float16 *)&local_e8,in_R8);
    local_128 = 0;
    uStack_120 = 0x406f000000000000;
    __addtf3(&local_138,(float16 *)&local_128,in_R8);
    local_168 = uVar1;
    uStack_160 = uVar2;
    __subtf3(&local_178,(float16 *)&local_168,in_R8);
    if (uVar5 < 0x3fff) {
      pfVar4 = local_78;
    }
    else {
      local_a8 = 0;
      uStack_a0 = 0;
      cVar3 = __getf2(&local_b8,(float16 *)&local_a8);
      local_d8 = uVar1;
      uStack_d0 = uVar2;
      pfVar4 = __addtf3((float16 *)&local_d8,&local_c8,in_R8);
      if (0 < (int)cVar3) {
        local_88 = 0;
        uStack_80 = 0xbfff000000000000;
        pfVar4 = __addtf3(&local_98,(float16 *)&local_88,in_R8);
      }
    }
  }
  return pfVar4;
}



float16 * __cdecl
add_and_denorm128(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2,int param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  compiler_rt_comparef_Order cVar5;
  float16 *pfVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  bool bVar10;
  uint extraout_XMM0_Da;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Dc;
  uint extraout_XMM0_Dd;
  uint extraout_XMM0_Dd_00;
  float16 local_178;
  undefined8 local_168;
  undefined8 uStack_160;
  float16 local_158;
  float16 local_148;
  undefined8 local_138;
  undefined8 uStack_130;
  float16 local_128;
  float16 local_118;
  float16 local_108;
  undefined8 local_f8;
  undefined8 uStack_f0;
  float16 local_e8;
  float16 local_d8;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  longlong local_88;
  longlong lStack_80;
  longlong local_68;
  longlong lStack_60;
  
  uVar1 = *(undefined8 *)__return_storage_ptr__;
  uVar2 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  uVar3 = *(undefined8 *)param_1;
  uVar4 = *(undefined8 *)((longlong)param_1 + 8);
  pfVar6 = param_2;
  local_b8 = uVar1;
  uStack_b0 = uVar2;
  local_a8 = uVar3;
  uStack_a0 = uVar4;
  __addtf3((float16 *)&local_b8,(float16 *)&local_a8,param_2);
  local_c8 = uVar1;
  uStack_c0 = uVar2;
  __subtf3(&local_d8,(float16 *)&local_c8,pfVar6);
  __subtf3(&local_118,&local_108,pfVar6);
  local_138 = uVar1;
  uStack_130 = uVar2;
  __subtf3((float16 *)&local_138,&local_128,pfVar6);
  local_f8 = uVar3;
  uStack_f0 = uVar4;
  __subtf3((float16 *)&local_f8,&local_e8,pfVar6);
  iVar9 = (int)pfVar6;
  __addtf3(&local_158,&local_148,pfVar6);
  local_168 = 0;
  uStack_160 = 0;
  cVar5 = __cmptf2(&local_178,(float16 *)&local_168);
  local_88 = CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da);
  lStack_80 = CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
  if ((int)cVar5 != 0) {
    bVar10 = (extraout_XMM0_Da & 1) == 0;
    iVar9 = CONCAT31((int3)((uint)iVar9 >> 8),bVar10);
    local_88 = CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da);
    lStack_80 = CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
    if (bVar10 != ((extraout_XMM0_Dd >> 0x10 & 0x7fff) + (int)param_2 != 0)) {
      uVar8 = (ulonglong)((extraout_XMM0_Dd_00 ^ extraout_XMM0_Dd) >> 0x1e & 0xfffffffe);
      uVar7 = CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da) - uVar8;
      local_68 = uVar7 + 1;
      lStack_60 = (CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc) -
                  (ulonglong)(CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da) < uVar8)) +
                  (ulonglong)(0xfffffffffffffffe < uVar7);
      local_88 = local_68;
      lStack_80 = lStack_60;
    }
  }
  pfVar6 = ldexp__func_50((float16 *)&local_88,(float16 *)((ulonglong)param_2 & 0xffffffff),iVar9);
  return pfVar6;
}


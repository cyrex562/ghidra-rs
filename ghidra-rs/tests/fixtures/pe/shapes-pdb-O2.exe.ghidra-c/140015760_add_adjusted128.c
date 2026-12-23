
float16 * __cdecl add_adjusted128(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  float16 *pfVar5;
  uint extraout_XMM0_Da;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dd;
  uint extraout_XMM0_Dd_00;
  float16 local_158;
  undefined8 local_148;
  undefined8 uStack_140;
  float16 local_138;
  float16 local_128;
  undefined8 local_118;
  undefined8 uStack_110;
  float16 local_108;
  float16 local_f8;
  float16 local_e8;
  undefined8 local_d8;
  undefined8 uStack_d0;
  float16 local_c8;
  float16 local_b8;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  
  uVar1 = *(undefined8 *)__return_storage_ptr__;
  uVar2 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  uVar3 = *(undefined8 *)param_1;
  uVar4 = *(undefined8 *)((longlong)param_1 + 8);
  local_98 = uVar1;
  uStack_90 = uVar2;
  local_88 = uVar3;
  uStack_80 = uVar4;
  __addtf3((float16 *)&local_98,(float16 *)&local_88,param_2);
  local_a8 = uVar1;
  uStack_a0 = uVar2;
  __subtf3(&local_b8,(float16 *)&local_a8,param_2);
  __subtf3(&local_f8,&local_e8,param_2);
  local_118 = uVar1;
  uStack_110 = uVar2;
  __subtf3((float16 *)&local_118,&local_108,param_2);
  local_d8 = uVar3;
  uStack_d0 = uVar4;
  __subtf3((float16 *)&local_d8,&local_c8,param_2);
  __addtf3(&local_138,&local_128,param_2);
  local_148 = 0;
  uStack_140 = 0;
  pfVar5 = (float16 *)__cmptf2(&local_158,(float16 *)&local_148);
  if ((int)pfVar5 != 0) {
    pfVar5 = (float16 *)CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da);
    if ((extraout_XMM0_Da & 1) == 0) {
      pfVar5 = (float16 *)
               (((ulonglong)pfVar5 | 1) -
               (ulonglong)((extraout_XMM0_Dd_00 ^ extraout_XMM0_Dd) >> 0x1e));
    }
  }
  return pfVar5;
}


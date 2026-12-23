
float16 * __cdecl fmaxq(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  undefined8 uVar1;
  float16 *pfVar2;
  undefined8 uVar3;
  ulonglong uVar4;
  float16 *pfVar5;
  undefined8 local_a8;
  float16 *pfStack_a0;
  undefined8 local_98;
  float16 *pfStack_90;
  undefined8 local_88;
  ulonglong uStack_80;
  undefined8 local_78;
  ulonglong uStack_70;
  undefined8 local_68;
  float16 *pfStack_60;
  undefined8 local_58;
  ulonglong uStack_50;
  undefined8 local_48;
  float16 *pfStack_40;
  undefined8 local_38;
  ulonglong uStack_30;
  
  uVar1 = *(undefined8 *)__return_storage_ptr__;
  pfVar2 = *(float16 **)((longlong)__return_storage_ptr__ + 8);
  uVar3 = *(undefined8 *)param_1;
  uVar4 = *(ulonglong *)((longlong)param_1 + 8);
  local_a8 = uVar1;
  pfStack_a0 = pfVar2;
  local_98 = uVar1;
  pfStack_90 = pfVar2;
  pfVar5 = (float16 *)__unordtf2((float16 *)&local_a8,(float16 *)&local_98);
  if ((((int)pfVar5 == 0) &&
      (local_88 = uVar3, uStack_80 = uVar4, local_78 = uVar3, uStack_70 = uVar4,
      pfVar5 = (float16 *)__unordtf2((float16 *)&local_88,(float16 *)&local_78), (int)pfVar5 == 0))
     && (pfVar5 = pfVar2, -1 < (longlong)(uVar4 ^ (ulonglong)pfVar2))) {
    local_68 = uVar1;
    pfStack_60 = pfVar2;
    local_58 = uVar3;
    uStack_50 = uVar4;
    local_48 = uVar1;
    pfStack_40 = pfVar2;
    local_38 = uVar3;
    uStack_30 = uVar4;
    pfVar5 = (float16 *)__cmptf2((float16 *)&local_48,(float16 *)&local_38);
  }
  return pfVar5;
}



float16 * __cdecl __strtold(float16 *__return_storage_ptr__,char *param_1,char **param_2)

{
  uint uVar1;
  ushort uVar2;
  ulong auVar3 [2];
  ulong local_1c [2];
  short local_14 [2];
  
  uVar1 = __strtodg(param_1,param_2,&fpi0,(long *)local_14,local_1c);
  auVar3[0]._0_2_ = 0;
  auVar3[0]._2_2_ = 0;
  auVar3[1]._0_2_ = 0;
  auVar3[1]._2_2_ = 0;
  uVar2 = 0;
  switch(uVar1 & 7) {
  default:
    uVar2 = 0;
    break;
  case 1:
  case 5:
    uVar2 = local_14[0] + 0x403e;
  case 2:
    auVar3 = local_1c;
    goto joined_r0x00014003683e;
  case 3:
    uVar2 = 0x7fff;
    auVar3[0]._0_2_ = 0;
    auVar3[0]._2_2_ = 0;
    auVar3[1]._0_2_ = 0;
    auVar3[1]._2_2_ = 0x8000;
joined_r0x00014003683e:
    if ((uVar1 & 8) == 0) goto LAB_14003681c;
    goto LAB_140036816;
  case 4:
    auVar3 = (ulong  [2])NanDflt_ldus_D2A._0_8_;
    uVar2 = NanDflt_ldus_D2A[4];
  }
  if ((uVar1 & 8) != 0) {
LAB_140036816:
    uVar2 = uVar2 | 0x8000;
  }
LAB_14003681c:
  *(ulong (*) [2])__return_storage_ptr__ = auVar3;
  *(ushort *)((longlong)__return_storage_ptr__ + 8) = uVar2;
  return __return_storage_ptr__;
}


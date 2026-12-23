
float10 * __cdecl __subxf3(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  float10 *pfVar1;
  undefined4 unaff_EBP;
  undefined4 unaff_retaddr;
  undefined4 in_stack_00000016;
  undefined2 in_stack_ffffffee;
  
  pfVar1 = add_f80(__return_storage_ptr__,
                   (float10)CONCAT64(SUB106(-(float10)CONCAT46(in_stack_00000016,param_1._4_6_),0),
                                     CONCAT22(in_stack_ffffffee,param_1._0_2_)),
                   (float10)CONCAT64(CONCAT24(__return_storage_ptr__._0_2_,unaff_retaddr),unaff_EBP)
                  );
  return pfVar1;
}



<NoType> __cdecl sincosl(float10 param_1,float10 *param_2,float10 *param_3)

{
  <NoType> <Var1;
  unkbyte10 *in_stack_00000010;
  undefined2 in_stack_ffffffda;
  undefined6 in_stack_ffffffdc;
  undefined4 uStack_1e;
  float10 local_18;
  
  <Var1 = sincos_f80(SUB104(param_1,0),
                     (float10)CONCAT64(in_stack_ffffffdc,
                                       CONCAT22(in_stack_ffffffda,
                                                (short)((unkuint10)param_1 >> 0x40))));
  *in_stack_00000010 = CONCAT46(uStack_1e,in_stack_ffffffdc);
  *param_2 = local_18;
  return <Var1;
}


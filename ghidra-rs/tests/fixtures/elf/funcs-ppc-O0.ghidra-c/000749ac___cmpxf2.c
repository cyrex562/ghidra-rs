
/* WARNING: Type propagation algorithm not settling */

compiler_rt_comparef_Order
__cmpxf2(compiler_rt_f80__struct_2_Abi *a,compiler_rt_f80__struct_2_Abi *b)

{
  undefined1 uVar1;
  ushort in__r5;
  uint uVar2;
  compiler_rt_comparef_Order cVar3;
  uint uVar4;
  compiler_rt_f80__struct_2_Abi *in_stack_00000010;
  compiler_rt_f80__struct_2_Abi *in_stack_00000014;
  ushort in_stack_0000001a;
  
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  cVar3 = gt;
  if ((((~in__r5 & 0x7fff) != 0) ||
      (b == (compiler_rt_f80__struct_2_Abi *)0x0 && a == (compiler_rt_f80__struct_2_Abi *)0x80000000
      )) && ((uVar4 = (uint)(short)in_stack_0000001a, (~uVar4 & 0x7fff) != 0 ||
             (in_stack_00000014 == (compiler_rt_f80__struct_2_Abi *)0x0 &&
              in_stack_00000010 == (compiler_rt_f80__struct_2_Abi *)0x80000000)))) {
    uVar2 = (uint)(short)in__r5;
    cVar3 = eq;
    if ((((b != (compiler_rt_f80__struct_2_Abi *)0x0 || ((in_stack_0000001a | in__r5) & 0x7fff) != 0
          ) || in_stack_00000014 != (compiler_rt_f80__struct_2_Abi *)0x0) ||
         (a != (compiler_rt_f80__struct_2_Abi *)0x0 ||
         in_stack_00000010 != (compiler_rt_f80__struct_2_Abi *)0x0)) &&
       ((b != in_stack_00000014 || a != in_stack_00000010 || (uVar2 != uVar4)))) {
      if ((uVar2 & 0xffff8000) == (uVar4 & 0xffff8000)) {
        uVar1 = in_stack_00000010 <= a;
        if (a == in_stack_00000010) {
          uVar1 = in_stack_00000014 <= b;
        }
        if (in__r5 != in_stack_0000001a) {
          uVar1 = in_stack_0000001a <= in__r5;
        }
        return -(uint)(((uVar2 & 0x8000) != 0) != !(bool)uVar1) | gt;
      }
      cVar3 = lt;
      if ((short)in_stack_0000001a <= (short)in__r5) {
        return gt;
      }
    }
  }
  return cVar3;
}


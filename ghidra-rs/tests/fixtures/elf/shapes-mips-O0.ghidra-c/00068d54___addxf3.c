
void __addxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  undefined4 *puVar1;
  undefined2 in_stack_00000020;
  undefined4 local_40;
  undefined4 local_3c;
  undefined2 local_38;
  undefined1 auStackY_36 [6];
  undefined4 local_20;
  undefined4 local_1c;
  undefined2 local_18;
  
  local_3c = a._12_4_;
  local_40 = a._8_4_;
  puVar1 = (undefined4 *)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_38 = (undefined2)b.mantissa;
  add_f80((f80)CONCAT28((short)(auStackY_36 + 6),CONCAT44(&local_40,&local_20)),
          (f80)CONCAT28(in_stack_00000020,b._8_8_));
  *(undefined2 *)(puVar1 + 2) = local_18;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}


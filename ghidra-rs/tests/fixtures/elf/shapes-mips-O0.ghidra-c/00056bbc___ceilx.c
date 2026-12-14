
void __ceilx(compiler_rt_f80__struct_2_Abi x)

{
  bool bVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  ushort uVar5;
  ushort in_stack_00000010;
  undefined2 in_stack_ffffffa0;
  ushort uVar6;
  undefined2 in_stack_ffffffa2;
  undefined4 in_stack_ffffffa4;
  u16 uVar7;
  undefined1 local_54 [12];
  int local_48;
  int local_44;
  ushort local_40;
  int local_38;
  int local_34;
  ushort local_30;
  
  iVar4 = x._12_4_;
  iVar3 = x._8_4_;
  piVar2 = (int *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u80 e@[???]
                       Unresolved local var: bool positive@[???] */
  uVar5 = in_stack_00000010 & 0x7fff;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((uVar5 < 0x403e) && ((iVar3 != 0 || uVar5 != 0) || iVar4 != 0)) {
    if ((iVar3 == 0 && iVar4 == 0) && (in_stack_00000010 == 0)) {
      in_stack_00000010 = 0;
      iVar3 = 0;
      iVar4 = 0;
    }
    else {
      uVar7 = x.exponent;
      if ((short)in_stack_00000010 < 0) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        local_44 = 0x80000000;
        local_40 = 0xc03e;
        local_48 = 0;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28(uVar7,CONCAT44(in_stack_ffffffa4,
                                             CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
        local_44 = 0x80000000;
        local_40 = 0x403e;
        local_48 = 0;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28((short)local_38,
                              CONCAT44(in_stack_ffffffa4,
                                       CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        local_48 = iVar3;
        local_44 = iVar4;
        local_40 = uVar5;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28((short)local_38,
                              CONCAT44(in_stack_ffffffa4,
                                       CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
        uVar6 = local_30;
      }
      else {
        local_44 = 0x80000000;
        local_40 = 0x403e;
        local_48 = 0;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28(uVar7,CONCAT44(in_stack_ffffffa4,
                                             CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        local_44 = 0x80000000;
        local_40 = 0xc03e;
        local_48 = 0;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28((short)local_38,
                              CONCAT44(in_stack_ffffffa4,
                                       CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        local_40 = in_stack_00000010 | 0x8000;
        local_48 = iVar3;
        local_44 = iVar4;
        add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                (f80)CONCAT28((short)local_38,
                              CONCAT44(in_stack_ffffffa4,
                                       CONCAT22(in_stack_ffffffa2,in_stack_ffffffa0))));
        uVar6 = local_30;
      }
      if (uVar5 < 0x3fff) {
        iVar4 = -0x80000000;
        bVar1 = (short)in_stack_00000010 < 0;
        in_stack_00000010 = 0x8000;
        if (bVar1) {
          iVar4 = 0;
        }
        else {
          in_stack_00000010 = 0x3fff;
        }
        iVar3 = 0;
      }
      else {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
        local_30 = uVar6;
        if (((((uVar6 & 0x7fff) == 0x7fff) && (local_38 != 0 || local_34 != -0x80000000)) ||
            ((local_38 == 0 && (uVar6 & 0x7fff) == 0) && local_34 == 0)) || (-1 < (short)uVar6)) {
          add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                  (f80)CONCAT28(uVar7,CONCAT44(in_stack_ffffffa4,CONCAT22(in_stack_ffffffa2,uVar6)))
                 );
          iVar3 = local_38;
          iVar4 = local_34;
          in_stack_00000010 = local_30;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        }
        else {
          add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                  (f80)CONCAT28(uVar7,CONCAT44(in_stack_ffffffa4,CONCAT22(in_stack_ffffffa2,uVar6)))
                 );
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
          local_44 = 0x80000000;
          local_40 = 0x3fff;
          local_48 = 0;
          add_f80((f80)CONCAT28((short)&local_48,CONCAT44(local_54 + -4,&local_38)),
                  (f80)CONCAT28((short)local_38,
                                CONCAT44(in_stack_ffffffa4,CONCAT22(in_stack_ffffffa2,uVar6))));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
          iVar3 = local_38;
          iVar4 = local_34;
          in_stack_00000010 = local_30;
        }
      }
    }
  }
  piVar2[1] = iVar4;
  *piVar2 = iVar3;
  *(ushort *)(piVar2 + 2) = in_stack_00000010;
  return;
}


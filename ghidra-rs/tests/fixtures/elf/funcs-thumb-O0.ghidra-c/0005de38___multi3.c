
void __multi3(i128 a)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  undefined4 *puVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint in_stack_00000000;
  int in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  int in_stack_00000014;
  
  uVar6 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar5 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar4 = (undefined4 *)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) x@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,false) r@[???] */
  uVar9 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)in_stack_00000000);
  uVar7 = (uint)((ulonglong)uVar5 * (ulonglong)in_stack_00000010);
                    /* Unresolved local var: u64 t@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,false) r@[???]
                       Unresolved local var: u64 lower_mask@[???] */
  uVar8 = (uint)((ulonglong)uVar5 * (ulonglong)in_stack_00000008 >> 0x20);
  lVar1 = (ulonglong)uVar6 * (ulonglong)in_stack_0000000c +
          CONCAT44(in_stack_00000014 * uVar5 +
                   in_stack_00000010 * uVar6 +
                   (int)((ulonglong)uVar5 * (ulonglong)in_stack_00000010 >> 0x20) +
                   in_stack_00000004 * in_stack_00000008 +
                   in_stack_00000000 * in_stack_0000000c +
                   (int)((ulonglong)in_stack_00000008 * (ulonglong)in_stack_00000000 >> 0x20) +
                   (uint)CARRY4(uVar7,uVar9),uVar7 + uVar9);
  *puVar4 = (int)((ulonglong)uVar5 * (ulonglong)in_stack_00000008);
  lVar3 = (ulonglong)uVar5 * (ulonglong)in_stack_0000000c;
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = (ulonglong)uVar6 * (ulonglong)in_stack_00000008 + (lVar1 << 0x20 | (ulonglong)uVar8);
  uVar5 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar7 = (uint)((ulonglong)uVar6 * (ulonglong)in_stack_00000008 >> 0x20);
  *(longlong *)(puVar4 + 1) = lVar3 + lVar2;
  puVar4[3] = (int)((ulonglong)lVar1 >> 0x20) +
              (uint)(CARRY4((uint)lVar1,uVar7) ||
                    CARRY4((uint)lVar1 + uVar7,
                           (uint)CARRY4(uVar8,(uint)((ulonglong)uVar6 * (ulonglong)in_stack_00000008
                                                    )))) +
              (uint)(CARRY4(uVar5,uVar9) ||
                    CARRY4(uVar5 + uVar9,(uint)CARRY4((uint)lVar2,(uint)lVar3)));
  return;
}


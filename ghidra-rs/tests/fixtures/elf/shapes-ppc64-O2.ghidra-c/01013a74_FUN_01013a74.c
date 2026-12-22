
/* WARNING: Control flow encountered bad instruction data */

void FUN_01013a74(long param_1)

{
  long unaff_r2;
  int *piVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  ulong uVar7;
  int *piVar8;
  long lVar9;
  long in_r8;
  ulong uVar10;
  int *piVar11;
  
  lVar4 = *(long *)(param_1 + 0x28);
  if (lVar4 != 0) {
    piVar8 = *(int **)(param_1 + 0x18);
    in_r8 = *(long *)(param_1 + 0x20);
    piVar1 = (int *)0x0;
    uVar10 = (ulong)*(uint *)(unaff_r2 + 0x8510);
    lVar5 = 0;
    piVar11 = piVar8;
    do {
      iVar3 = *piVar11;
      if (iVar3 == 6) {
        lVar5 = (long)piVar8 - *(long *)(piVar11 + 4);
      }
      else if (*(long *)(unaff_r2 + -0x7fb8) == 0 || iVar3 != 2) {
        if (iVar3 == 7) {
          piVar1 = piVar11;
        }
        if ((iVar3 == 0x6474e551) &&
           (uVar6 = *(ulong *)(piVar11 + 10), (uVar10 & 0xffffffff) < uVar6)) {
          uVar10 = 0x800000;
          if (uVar6 >> 0x17 == 0) {
            uVar10 = uVar6;
          }
          *(int *)(unaff_r2 + 0x8510) = (int)uVar10;
        }
      }
      else {
        lVar5 = *(long *)(unaff_r2 + -0x7fb8) - *(long *)(piVar11 + 4);
      }
      piVar11 = (int *)((long)piVar11 + in_r8);
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
    if (piVar1 != (int *)0x0) {
      uVar6 = *(long *)(piVar1 + 4) + lVar5;
      uVar10 = *(ulong *)(piVar1 + 0xc);
      lVar4 = *(long *)(piVar1 + 10);
      *(undefined8 *)(unaff_r2 + 0x8550) = *(undefined8 *)(piVar1 + 8);
      in_r8 = 1;
      *(long *)(unaff_r2 + 0x86f0) = unaff_r2 + 0x8540;
      *(ulong *)(unaff_r2 + 0x8548) = uVar6;
      *(ulong *)(unaff_r2 + 0x8560) = uVar10;
      *(undefined8 *)(unaff_r2 + 0x8708) = 1;
      goto LAB_01013b8c;
    }
  }
  uVar10 = *(ulong *)(unaff_r2 + 0x8560);
  lVar4 = *(long *)(unaff_r2 + 0x8558);
  uVar6 = *(ulong *)(unaff_r2 + 0x8548);
LAB_01013b8c:
  uVar7 = uVar10 - 1 & uVar6;
  lVar4 = (uVar10 - 1 & -(lVar4 + uVar6)) + lVar4;
  *(long *)(unaff_r2 + 0x8558) = lVar4;
  *(ulong *)(unaff_r2 + 0x8568) = uVar7;
  if (uVar10 < 8) {
    uVar10 = 8;
    *(undefined8 *)(unaff_r2 + 0x8560) = 8;
  }
  lVar5 = uVar7 + lVar4;
  lVar9 = unaff_r2 + 0x86e0;
  *(ulong *)(unaff_r2 + 0x8700) = uVar10;
  uVar10 = lVar5 + uVar10 + 0xdf & 0xfffffffffffffff8;
  *(ulong *)(unaff_r2 + 0x86f8) = uVar10;
  if (uVar10 < 0x151) {
    lVar2 = unaff_r2 + 0x8570;
  }
  else {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r7@[???]
                       Unresolved local var: long r8@[???] */
    lVar5 = 3;
    lVar4 = 0x22;
    lVar9 = -1;
    in_r8 = 0;
    syscall(0);
    lVar2 = 0;
  }
  FUN_01013960(lVar2,uVar10,lVar5,lVar4,lVar9,in_r8);
  iVar3 = FUN_01013890();
  if (iVar3 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  return;
}


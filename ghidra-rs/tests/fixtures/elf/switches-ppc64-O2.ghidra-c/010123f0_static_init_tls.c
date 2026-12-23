
/* WARNING: Control flow encountered bad instruction data */

void static_init_tls(size_t *aux)

{
  int *piVar1;
  long lVar2;
  int iVar3;
  size_t sVar4;
  long lVar5;
  ulong uVar6;
  ulong uVar7;
  long lVar8;
  int *piVar9;
  long lVar10;
  size_t sVar11;
  ulong uVar12;
  int *piVar13;
  long in_r12;
  
                    /* Unresolved local var: Phdr * tls_phdr@[???]
                       Unresolved local var: size_t base@[???]
                       Unresolved local var: uchar * p@[???]
                       Unresolved local var: size_t n@[???]
                       Unresolved local var: Phdr * phdr@[???]
                       Unresolved local var: void * mem@[???] */
  sVar4 = aux[5];
  if (sVar4 != 0) {
    piVar9 = (int *)aux[3];
    sVar11 = aux[4];
    piVar1 = (int *)0x0;
    uVar12 = (ulong)*(uint *)(in_r12 + 0x23bb8);
    lVar5 = 0;
    piVar13 = piVar9;
    do {
      iVar3 = *piVar13;
      if (iVar3 == 6) {
        lVar5 = (long)piVar9 - *(long *)(piVar13 + 4);
      }
      else if (*(long *)(in_r12 + 0x13948) == 0 || iVar3 != 2) {
        if (iVar3 == 7) {
          piVar1 = piVar13;
        }
        if ((iVar3 == 0x6474e551) &&
           (uVar6 = *(ulong *)(piVar13 + 10), (uVar12 & 0xffffffff) < uVar6)) {
          uVar12 = 0x800000;
          if (uVar6 >> 0x17 == 0) {
            uVar12 = uVar6;
          }
          *(int *)(in_r12 + 0x23bb8) = (int)uVar12;
        }
      }
      else {
        lVar5 = *(long *)(in_r12 + 0x13948) - *(long *)(piVar13 + 4);
      }
      piVar13 = (int *)((long)piVar13 + sVar11);
      sVar4 = sVar4 - 1;
    } while (sVar4 != 0);
    if (piVar1 != (int *)0x0) {
      uVar6 = *(long *)(piVar1 + 4) + lVar5;
      uVar12 = *(ulong *)(piVar1 + 0xc);
      lVar5 = *(long *)(piVar1 + 10);
      *(undefined8 *)(in_r12 + 0x23bd8) = *(undefined8 *)(piVar1 + 8);
      *(long *)(in_r12 + 0x23d78) = in_r12 + 0x23bc8;
      *(ulong *)(in_r12 + 0x23bd0) = uVar6;
      *(ulong *)(in_r12 + 0x23be8) = uVar12;
      *(undefined8 *)(in_r12 + 0x23d90) = 1;
      goto LAB_01012510;
    }
  }
  uVar12 = *(ulong *)(in_r12 + 0x23be8);
  lVar5 = *(long *)(in_r12 + 0x23be0);
  uVar6 = *(ulong *)(in_r12 + 0x23bd0);
LAB_01012510:
  uVar7 = uVar12 - 1 & uVar6;
  lVar5 = (uVar12 - 1 & -(lVar5 + uVar6)) + lVar5;
  *(long *)(in_r12 + 0x23be0) = lVar5;
  *(ulong *)(in_r12 + 0x23bf0) = uVar7;
  if (uVar12 < 8) {
    uVar12 = 8;
    *(undefined8 *)(in_r12 + 0x23be8) = 8;
  }
  lVar8 = uVar7 + lVar5;
  lVar10 = in_r12 + 0x23d68;
  *(ulong *)(in_r12 + 0x23d88) = uVar12;
  uVar12 = lVar8 + uVar12 + 0xdf & 0xfffffffffffffff8;
  *(ulong *)(in_r12 + 0x23d80) = uVar12;
  if (uVar12 < 0x151) {
    lVar2 = in_r12 + 0x23bf8;
  }
  else {
    lVar8 = 3;
    lVar5 = 0x22;
    lVar10 = -1;
    syscall(0);
    lVar2 = 0;
  }
  FUN_010122e4(lVar2,uVar12,lVar8,lVar5,lVar10);
  iVar3 = FUN_01012214();
  if (iVar3 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  return;
}


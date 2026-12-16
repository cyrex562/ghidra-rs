
/* WARNING: Removing unreachable block (ram,0x00031a40) */
/* WARNING: Removing unreachable block (ram,0x00031a48) */

void static_init_tls(size_t *aux)

{
  int iVar1;
  uint uVar2;
  undefined1 *mem;
  void *p;
  int iVar3;
  ulonglong uVar4;
  int *piVar5;
  int *piVar6;
  uint uVar7;
  int *piVar8;
  
                    /* Unresolved local var: Phdr * tls_phdr@[???]
                       Unresolved local var: size_t base@[???]
                       Unresolved local var: uchar * p@[???]
                       Unresolved local var: size_t n@[???]
                       Unresolved local var: Phdr * phdr@[???]
                       Unresolved local var: void * mem@[???] */
  uVar4 = (ulonglong)aux[5];
  if (uVar4 != 0) {
    iVar3 = 0;
    piVar6 = (int *)aux[3];
    piVar5 = (int *)0x0;
    uVar7 = __default_stacksize;
    do {
      iVar1 = *piVar6;
      if (iVar1 == 6) {
        iVar3 = (int)aux[3] - piVar6[2];
        piVar8 = piVar5;
      }
      else {
        piVar8 = piVar6;
        if (iVar1 != 7) {
          piVar8 = piVar5;
        }
        if (iVar1 == 0x6474e551) {
          uVar2 = piVar6[5];
          if (uVar7 < uVar2) {
            __default_stacksize = uVar2;
            uVar7 = uVar2;
            if ((uVar2 & 0xff800000) != 0) {
              __default_stacksize = 0x800000;
              uVar7 = __default_stacksize;
            }
          }
        }
      }
      piVar6 = (int *)((int)piVar6 + aux[4]);
      uVar4 = uVar4 - 1;
      piVar5 = piVar8;
    } while (uVar4 != 0);
    if (piVar8 != (int *)0x0) {
      main_tls.len = piVar8[4];
      main_tls.align = piVar8[7];
      main_tls.size = piVar8[5];
      main_tls.image = (void *)(piVar8[2] + iVar3);
      __libc.tls_cnt = 1;
      __libc.tls_head = &main_tls;
    }
  }
  main_tls.size = (main_tls.align - 1 & -(main_tls.size + (int)main_tls.image)) + main_tls.size;
  main_tls.offset = main_tls.align - 1 & (uint)main_tls.image;
  if (main_tls.align < 4) {
    main_tls.align = 4;
  }
  __libc.tls_size = main_tls.offset + main_tls.size + main_tls.align + 0x7b & 0xfffffffc;
  if (__libc.tls_size < 0xb5) {
    mem = builtin_tls;
  }
  else {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r7@[???]
                       Unresolved local var: long r8@[???] */
    syscall(0);
    mem = (uchar *)0x0;
  }
  __libc.tls_align = main_tls.align;
  p = __copy_tls(mem);
  iVar3 = __init_tp(p);
  if (iVar3 < 0) {
    uRam00000000 = 0;
  }
  return;
}


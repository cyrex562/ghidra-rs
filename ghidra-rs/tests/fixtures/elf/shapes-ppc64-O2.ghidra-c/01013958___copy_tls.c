
void * __copy_tls(uchar *mem)

{
  ulong uVar1;
  long lVar2;
  ulong uVar3;
  long in_r12;
  uchar *puVar4;
  long *plVar5;
  uchar *puVar6;
  
                    /* Unresolved local var: uintptr_t * dtv@[???]
                       Unresolved local var: pthread_t td@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: tls_module * p@[???] */
  uVar1 = *(ulong *)(in_r12 + 0x252f8);
  lVar2 = *(long *)(in_r12 + 0x252e8);
  plVar5 = *(long **)(in_r12 + 0x252e0);
  uVar3 = ~uVar1;
  puVar6 = mem + (*(long *)(in_r12 + 0x252f0) - 1U & -(long)mem - 200U);
  if (plVar5 != (long *)0x0) {
    puVar4 = mem + lVar2 + uVar1 * -8 + -8;
    do {
      puVar4 = puVar4 + 8;
      *(uchar **)puVar4 = puVar6 + plVar5[5] + 0x80c8;
      memcpyFast(puVar6 + plVar5[5] + 200,(____const_u8)plVar5[1],plVar5[2]);
      plVar5 = (long *)*plVar5;
    } while (plVar5 != (long *)0x0);
    uVar1 = *(ulong *)(in_r12 + 0x252f8);
  }
  *(ulong *)(mem + uVar3 * 8 + lVar2) = uVar1;
  *(uchar **)(puVar6 + 0xc0) = mem + uVar3 * 8 + lVar2;
  return puVar6;
}


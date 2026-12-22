
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void * ___copy_tls(uchar *mem)

{
  long lVar1;
  uchar *puVar2;
  long *plVar3;
  uchar *puVar4;
  
                    /* local function entry for global function __copy_tls at {@address 010139b0} */
  lVar1 = ~_DAT_01030958 * 8 + _DAT_01030948;
  puVar4 = mem + (_DAT_01030950 - 1U & -(long)mem - 200U);
  if (_DAT_01030940 != (long *)0x0) {
    puVar2 = mem + _DAT_01030948 + _DAT_01030958 * -8 + -8;
    plVar3 = _DAT_01030940;
    do {
      puVar2 = puVar2 + 8;
      *(uchar **)puVar2 = puVar4 + plVar3[5] + 0x80c8;
      memcpyFast(puVar4 + plVar3[5] + 200,(____const_u8)plVar3[1],plVar3[2]);
      plVar3 = (long *)*plVar3;
    } while (plVar3 != (long *)0x0);
  }
  *(ulong *)(mem + lVar1) = _DAT_01030958;
  *(uchar **)(puVar4 + 0xc0) = mem + lVar1;
  return puVar4;
}


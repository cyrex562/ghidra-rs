
/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void ___init_tls(size_t *aux)

{
  int iVar1;
  int *piVar2;
  uchar *mem;
  void *p;
  size_t sVar3;
  long lVar4;
  ulong uVar5;
  int *piVar6;
  ulong uVar7;
  
                    /* local function entry for global function __init_tls at {@address 01011fd8} */
  sVar3 = aux[5];
  if (sVar3 != 0) {
    piVar2 = (int *)0x0;
    uVar5 = (ulong)_DAT_0102da08;
    lVar4 = 0;
    piVar6 = (int *)aux[3];
    do {
      iVar1 = *piVar6;
      if (iVar1 == 6) {
        lVar4 = (long)aux[3] - *(long *)(piVar6 + 4);
      }
      else if (_DAT_0101d900 == 0 || iVar1 != 2) {
        if (iVar1 == 7) {
          piVar2 = piVar6;
        }
        if ((iVar1 == 0x6474e551) && (uVar7 = *(ulong *)(piVar6 + 10), (uVar5 & 0xffffffff) < uVar7)
           ) {
          uVar5 = 0x800000;
          if (uVar7 >> 0x17 == 0) {
            uVar5 = uVar7;
          }
          _DAT_0102da08 = (uint)uVar5;
        }
      }
      else {
        lVar4 = _DAT_0101d900 - *(long *)(piVar6 + 4);
      }
      piVar6 = (int *)((long)piVar6 + aux[4]);
      sVar3 = sVar3 - 1;
    } while (sVar3 != 0);
    if (piVar2 != (int *)0x0) {
      _DAT_0102da28 = *(undefined8 *)(piVar2 + 8);
      _DAT_0102da20 = *(long *)(piVar2 + 4) + lVar4;
      _DAT_0102da38 = *(ulong *)(piVar2 + 0xc);
      _DAT_0102da30 = *(long *)(piVar2 + 10);
      _DAT_0102dbc8 = 0x102da18;
      _DAT_0102dbe0 = 1;
    }
  }
  _DAT_0102da40 = _DAT_0102da38 - 1 & _DAT_0102da20;
  _DAT_0102da30 = (_DAT_0102da38 - 1 & -(_DAT_0102da30 + _DAT_0102da20)) + _DAT_0102da30;
  if (_DAT_0102da38 < 8) {
    _DAT_0102da38 = 8;
  }
  _DAT_0102dbd0 = _DAT_0102da40 + _DAT_0102da30 + _DAT_0102da38 + 0xdf & 0xfffffffffffffff8;
  if (_DAT_0102dbd0 < 0x151) {
    mem = (uchar *)0x102da48;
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
  _DAT_0102dbd8 = _DAT_0102da38;
  p = ___copy_tls(mem);
  iVar1 = ___init_tp(p);
  if (iVar1 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  return;
}


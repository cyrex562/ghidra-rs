
/* WARNING: Removing unreachable block (ram,0x0003bb00) */

c_int pthread_spin_trylock(c_int *s)

{
  c_int cVar1;
  undefined4 in_register_00000018;
  c_int cVar2;
  char in_RESERVE;
  
                    /* Unresolved local var: c.pthread.SpinLock * spin@[???] */
  cVar2 = 0;
  if (*s == 0) {
    if (in_RESERVE != '\0') {
      cVar1 = storeWordConditionalIndexed(0x10,0,CONCAT44(in_register_00000018,s));
      *s = cVar1;
    }
    sync(1);
  }
  else {
    cVar2 = 0x10;
  }
  return cVar2;
}


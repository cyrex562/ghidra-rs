
undefined8 * pcache1Create(int param_1,int param_2,int param_3)

{
  int iVar1;
  undefined8 *__s;
  size_t __n;
  undefined8 *puVar2;
  
  __n = (size_t)(DAT_004db5b4 * 0x50 + 0x58);
  __s = (undefined8 *)sqlite3Malloc(__n);
  if (__s != (undefined8 *)0x0) {
    memset(__s,0,__n);
    puVar2 = (undefined8 *)&pcache1_g;
    if (DAT_004db5b4 != 0) {
      *(undefined4 *)(__s + 0xd) = 10;
      puVar2 = __s + 0xb;
    }
    if (*(short *)((long)puVar2 + 0x2e) == 0) {
      *(undefined2 *)((long)puVar2 + 0x2e) = 1;
      puVar2[8] = puVar2 + 3;
      puVar2[9] = puVar2 + 3;
    }
    *__s = puVar2;
    *(int *)(__s + 3) = param_1 + 0x38 + param_2;
    *(int *)(__s + 2) = param_1;
    *(uint *)((long)__s + 0x1c) = (uint)(param_3 != 0);
    *(int *)((long)__s + 0x14) = param_2;
    pcache1ResizeHash(__s);
    if (param_3 == 0) {
      __s[1] = __s + 6;
      iVar1 = *(int *)((long)__s + 0x3c);
    }
    else {
      iVar1 = *(int *)((long)puVar2 + 0xc);
      *(undefined4 *)(__s + 4) = 10;
      *(ulong *)((long)puVar2 + 0xc) =
           CONCAT44((int)puVar2[1] - iVar1,(int)((ulong)puVar2[1] >> 0x20) + 10);
      __s[1] = (undefined1 *)((long)puVar2 + 0x14);
      iVar1 = *(int *)((long)__s + 0x3c);
    }
    if (iVar1 != 0) {
      return __s;
    }
    pcache1Destroy(__s);
  }
  return (undefined8 *)0x0;
}


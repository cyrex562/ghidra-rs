
int __cdecl fprintf(_iobuf *param_1,char *param_2)

{
  ulong64 *puVar1;
  int iVar2;
  undefined1 uStack0000000c;
  
  puVar1 = __local_stdio_printf_options();
  iVar2 = ___stdio_common_vfprintf
                    ((int)*puVar1,*(undefined4 *)((int)puVar1 + 4),param_1,param_2,0,&uStack0000000c
                    );
  return iVar2;
}


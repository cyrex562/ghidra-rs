
int __cdecl vfprintf(_iobuf *param_1,char *param_2,char *param_3)

{
  ulong64 *puVar1;
  int iVar2;
  
  puVar1 = __local_stdio_printf_options();
  iVar2 = ___stdio_common_vfprintf
                    ((int)*puVar1,*(undefined4 *)((int)puVar1 + 4),param_1,param_2,0,param_3);
  return iVar2;
}


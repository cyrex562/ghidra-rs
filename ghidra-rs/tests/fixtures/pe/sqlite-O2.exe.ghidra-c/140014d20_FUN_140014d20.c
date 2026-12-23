
undefined8 FUN_140014d20(longlong *param_1,longlong *param_2)

{
  undefined8 *puVar1;
  longlong lVar2;
  char *_Str2;
  int iVar3;
  char *_Str1;
  longlong *plVar4;
  
  puVar1 = (undefined8 *)param_1[0x45];
joined_r0x000140014d3f:
  do {
    if (puVar1 == (undefined8 *)0x0) {
      return 0;
    }
    lVar2 = puVar1[2];
    puVar1 = (undefined8 *)*puVar1;
    if ((param_2 != (longlong *)0x0) && (_Str1 = (char *)*param_2, _Str1 != (char *)0x0)) {
      _Str2 = *(char **)(lVar2 + 8);
      plVar4 = param_2;
      do {
        plVar4 = plVar4 + 1;
        iVar3 = strcmp(_Str1,_Str2);
        if (iVar3 == 0) goto joined_r0x000140014d3f;
        _Str1 = (char *)*plVar4;
      } while (_Str1 != (char *)0x0);
    }
    FUN_140053e20((longlong)param_1,*(byte **)(lVar2 + 8),0,0,0);
    if (*(char *)((longlong)param_1 + 99) != '\0') {
      FUN_1400303b0(param_1,0);
    }
  } while( true );
}


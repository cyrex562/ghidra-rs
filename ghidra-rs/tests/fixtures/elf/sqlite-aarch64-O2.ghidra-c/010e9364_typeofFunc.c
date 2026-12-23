
void typeofFunc(undefined8 param_1,undefined8 param_2,long *param_3)

{
  setResultStrOrError(param_1,(&trimFunc_azOne)
                              [(byte)sqlite3_value_type_aType
                                     [(ulong)*(ushort *)(*param_3 + 8) & 0x3f]],0xffffffff,1,0);
  return;
}


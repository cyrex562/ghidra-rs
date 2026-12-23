
/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

<unnamed_tag_00001AF0> __cdecl
__libunwind_seh_personality
          (int param_1,<unnamed_tag_000015F9> param_2,ulong64 param_3,_Unwind_Exception *param_4,
          _Unwind_Context *param_5)

{
  int iVar1;
  <unnamed_tag_00001AF0> <Var2;
  undefined8 local_a8 [3];
  undefined4 local_90;
  _Unwind_Exception *local_88;
  _Unwind_Context *local_80;
  ulonglong local_78;
  
  local_a8[0] = 0x20474343;
  local_90 = 3;
  local_80 = param_5;
  local_78 = (ulonglong)param_2;
  local_88 = param_4;
  iVar1 = (**(code **)(param_5 + 0x88))
                    (local_a8,*(undefined8 *)(param_5 + 0x70),*(undefined8 *)(param_5 + 0x80),
                     param_5 + 0x58);
  if (iVar1 == 0) {
    <Var2 = _URC_END_OF_STACK;
  }
  else if (iVar1 == 4) {
    <Var2 = (param_2 & (_UA_CLEANUP_PHASE|_UA_SEARCH_PHASE)) == _UA_CLEANUP_PHASE |
            _URC_HANDLER_FOUND;
  }
  else if (iVar1 == 1) {
    <Var2 = _URC_CONTINUE_UNWIND;
  }
  else {
    <Var2 = (param_2 & (_UA_CLEANUP_PHASE|_UA_SEARCH_PHASE)) == _UA_CLEANUP_PHASE ^
            _URC_FATAL_PHASE1_ERROR;
  }
  return <Var2;
}


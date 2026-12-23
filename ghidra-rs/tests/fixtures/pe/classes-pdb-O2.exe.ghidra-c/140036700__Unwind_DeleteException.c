
/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

void __cdecl _Unwind_DeleteException(_Unwind_Exception_conflict *param_1)

{
  if (param_1->exception_cleanup ==
      (_func___cdecl_void_<unnamed_tag_00001AF0>__Unwind_Exception_ptr *)0x0) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140036716. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*param_1->exception_cleanup)(_URC_FOREIGN_EXCEPTION_CAUGHT,(_Unwind_Exception *)param_1);
  return;
}



/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

<unnamed_tag_00001AF0> __cdecl
_Unwind_ForcedUnwind
          (_Unwind_Exception *param_1,
          _func___cdecl_<unnamed_tag_00001AF0>_int_<unnamed_tag_000015F9>_ulong64__Unwind_Exception_ptr__Unwind_Context_ptr_void_ptr
          *param_2,void *param_3)

{
  undefined8 in_XMM0_Qa;
  undefined8 in_XMM1_Qa;
  undefined8 in_XMM2_Qa;
  undefined8 in_XMM3_Qa;
  unw_context_t local_1d8;
  
  __unw_getcontext(in_XMM0_Qa,in_XMM1_Qa,in_XMM2_Qa,in_XMM3_Qa);
  param_1->private_[0] = (ulong64)param_2;
  param_1->private_[4] = (ulong64)param_3;
  unwind_phase2_forced(&local_1d8,param_1,param_2,param_3);
  return _URC_FATAL_PHASE2_ERROR;
}


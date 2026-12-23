
int __cdecl __unw_init_local(unw_cursor_t *param_1,unw_context_t *param_2)

{
  libunwind::UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64>::UnwindCursor
            ((UnwindCursor<libunwind::LocalAddressSpace,libunwind::Registers_x86_64> *)param_1,
             param_2,&libunwind::LocalAddressSpace::sThisAddressSpace);
  (**(code **)(param_1->data[0] + 0x68))(param_1,0);
  return 0;
}



out_of_range_conflict * __thiscall std::out_of_range::out_of_range(out_of_range *this,char *param_1)

{
  logic_error::logic_error((logic_error *)this,param_1);
  *(undefined ***)this = &PTR__logic_error_140055860;
  return (out_of_range_conflict *)&PTR__logic_error_140055860;
}


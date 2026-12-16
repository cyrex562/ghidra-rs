
c_div_t div(c_int a,c_int b)

{
  c_div_t cVar1;
  
  cVar1.rem = a - (a / b) * b;
  cVar1.quot = a / b;
  return cVar1;
}


entity hello is
end entity;

architecture sim of hello is
begin
  process
  begin
    report "hello from vhdl fixture";
    wait;
  end process;
end architecture;

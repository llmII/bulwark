(declare-project
  :name "bulwark"
  :description "Privilege-separated policy firewall system")

(declare-executable
  :name "bulwarkd"
  :entry "src/bulwarkd.janet"
  :install true)

(declare-executable
  :name "bulwark"
  :entry "src/bulwark.janet"
  :install true)

(declare-executable
  :name "bulwark-discover"
  :entry "src/discover.janet"
  :install true)

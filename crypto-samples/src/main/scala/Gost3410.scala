package crypto.gost3410

import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import org.bouncycastle.asn1.cryptopro.CryptoProObjectIdentifiers
import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves
import org.bouncycastle.asn1.rosstandart.RosstandartObjectIdentifiers
import org.bouncycastle.crypto.digests.GOST3411Digest
import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.GOST3410KeyPairGenerator
import org.bouncycastle.crypto.generators.GOST3410ParametersGenerator
import org.bouncycastle.crypto.params.ECGOST3410Parameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.GOST3410KeyGenerationParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.ECGOST3410Signer
import org.bouncycastle.crypto.signers.ECGOST3410_2012Signer
import org.bouncycastle.crypto.signers.GOST3410Signer
import org.bouncycastle.jcajce.spec.GOST3410ParameterSpec
import org.bouncycastle.jce.ECGOST3410NamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.{GOST3410ParameterSpec => Gost94ParameterSpec}
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

object Gost3410Samples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def gost3410WithJca(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(new GOST3410ParameterSpec("Tc26-Gost-3410-12-256-paramSetA"), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411-2012-256WITHECGOST3410-2012-256", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val publicKey = KeyFactory.getInstance("ECGOST3410-2012", "BC")
      .generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("GOST3411-2012-256WITHECGOST3410-2012-256", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def gost3410WithJcaNamedCurveTable(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(ECGOST3410NamedCurveTable.getParameterSpec("Tc26-Gost-3410-12-512-paramSetA"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411-2012-512WITHECGOST3410-2012-512", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def gost3410Legacy2001WithJca(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("GostR3410-2001-CryptoPro-A"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411WITHECGOST3410", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def gost3410Legacy94WithJca(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("GOST3410", "BC")
    keyPairGenerator.initialize(new Gost94ParameterSpec(CryptoProObjectIdentifiers.gostR3410_94_CryptoPro_A.getId))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411WITHGOST3410", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def gost3410WithBouncyCastleLightweight(): Boolean = {
    val domainParameters = new ECGOST3410Parameters(
      new ECNamedDomainParameters(
        ECGOST3410NamedCurves.getOID("Tc26-Gost-3410-12-256-paramSetA"),
        ECGOST3410NamedCurves.getByNameX9("Tc26-Gost-3410-12-256-paramSetA")
      ),
      ECGOST3410NamedCurves.getOID("Tc26-Gost-3410-12-256-paramSetA"),
      RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256
    )
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domainParameters, new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = new GOST3411_2012_256Digest()
    val hash = new Array[Byte](digest.getDigestSize)
    digest.update(message, 0, message.length)
    digest.doFinal(hash, 0)

    val signer = new ECGOST3410_2012Signer()
    signer.init(true, new ParametersWithRandom(keyPair.getPrivate, new SecureRandom()))
    val signature = signer.generateSignature(hash)

    val verifier = new ECGOST3410_2012Signer()
    verifier.init(false, keyPair.getPublic)
    verifier.verifySignature(hash, signature(0), signature(1))
  }

  def gost3410Legacy2001WithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(
      new ECKeyGenerationParameters(
        new ECNamedDomainParameters(
          ECGOST3410NamedCurves.getOID("GostR3410-2001-CryptoPro-A"),
          ECGOST3410NamedCurves.getByNameX9("GostR3410-2001-CryptoPro-A")
        ),
        new SecureRandom()
      )
    )
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = new GOST3411Digest()
    val hash = new Array[Byte](digest.getDigestSize)
    digest.update(message, 0, message.length)
    digest.doFinal(hash, 0)

    val signer = new ECGOST3410Signer()
    signer.init(true, new ParametersWithRandom(keyPair.getPrivate, new SecureRandom()))
    val signature = signer.generateSignature(hash)

    val verifier = new ECGOST3410Signer()
    verifier.init(false, keyPair.getPublic)
    verifier.verifySignature(hash, signature(0), signature(1))
  }

  def gost3410Legacy94WithBouncyCastleLightweight(): Boolean = {
    val parametersGenerator = new GOST3410ParametersGenerator()
    parametersGenerator.init(512, 1, new SecureRandom())
    val keyPairGenerator = new GOST3410KeyPairGenerator()
    keyPairGenerator.init(new GOST3410KeyGenerationParameters(new SecureRandom(), parametersGenerator.generateParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = new GOST3411Digest()
    val hash = new Array[Byte](digest.getDigestSize)
    digest.update(message, 0, message.length)
    digest.doFinal(hash, 0)

    val signer = new GOST3410Signer()
    signer.init(true, new ParametersWithRandom(keyPair.getPrivate, new SecureRandom()))
    val signature = signer.generateSignature(hash)

    val verifier = new GOST3410Signer()
    verifier.init(false, keyPair.getPublic)
    verifier.verifySignature(hash, signature(0), signature(1))
  }

  def gost3410WithBouncyCastlePkixContentSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(new GOST3410ParameterSpec("Tc26-Gost-3410-12-256-paramSetA"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val contentSigner = new JcaContentSignerBuilder("GOST3411-2012-256WITHECGOST3410-2012-256")
      .setProvider("BC")
      .build(keyPair.getPrivate)
    val outputStream = contentSigner.getOutputStream
    outputStream.write(message)
    outputStream.close()
    contentSigner.getSignature
  }

  def gost3410WithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("GOST3411-2012-256WITHECGOST3410-2012-256")
    algorithmIdentifier.getAlgorithm.getId
  }

  def gost3410WithCryptoProJcp(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("GOST3410_2012_256", "JCP")
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411_2012_256withGOST3410_2012_256", "JCP")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }
}
